package app

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/api"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/appregistrations"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/artifacts"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/audit"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/auth"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/azureauth"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/db"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/keyvault"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/notifications"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/resources"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/seed"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/tools"
	"github.com/jackc/pgx/v5/pgxpool"
)

type App struct {
	db               *pgxpool.Pool
	handler          *api.Server
	backgroundCancel context.CancelFunc
	backgroundWG     sync.WaitGroup
}

type rdpSigningProvider struct {
	store *AdminConfigStore
}

type adminConfigProvider struct {
	*AdminConfigStore
}

func (p rdpSigningProvider) GetRDPSigningRuntime(ctx context.Context) (resources.RDPSigningRuntimeConfig, error) {
	config, err := p.store.GetRDPSigningRuntime(ctx)
	if err != nil {
		return resources.RDPSigningRuntimeConfig{}, err
	}
	return resources.RDPSigningRuntimeConfig{
		Enabled:               config.Enabled,
		CertificateConfigured: config.CertificateConfigured,
		Subject:               config.Subject,
		ThumbprintSHA256:      config.ThumbprintSHA256,
		PFXBase64:             config.PFXBase64,
		PFXPassword:           config.PFXPassword,
		LeafCertBase64:        config.LeafCertBase64,
		RootCertBase64:        config.RootCertBase64,
		KeyStaysOnServer:      config.KeyStaysOnServer,
	}, nil
}

func (p rdpSigningProvider) SignRDPProfile(ctx context.Context, profileLines []string) (resources.RDPProfileSignature, error) {
	return p.store.SignRDPProfile(ctx, profileLines)
}

func (p adminConfigProvider) GetRDPSigningPublic(ctx context.Context) (api.RDPSigningPublicConfig, error) {
	config, err := p.AdminConfigStore.GetRDPSigningPublic(ctx)
	if err != nil {
		return api.RDPSigningPublicConfig{}, err
	}
	return api.RDPSigningPublicConfig{
		Enabled:               config.Enabled,
		CertificateConfigured: config.CertificateConfigured,
		Subject:               config.Subject,
		ThumbprintSHA256:      config.ThumbprintSHA256,
		LeafCertBase64:        config.LeafCertBase64,
		RootCertBase64:        config.RootCertBase64,
	}, nil
}

func New(cfg Config) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	ctx := context.Background()

	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}

	if cfg.ResetDBOnStart {
		if err := db.ResetPublicSchema(ctx, pool); err != nil {
			pool.Close()
			return nil, err
		}
	}

	if cfg.AutoMigrate {
		if err := db.RunMigrations(ctx, pool); err != nil {
			pool.Close()
			return nil, err
		}
	}

	if cfg.SeedOnStart {
		if err := seed.Run(ctx, pool); err != nil {
			pool.Close()
			return nil, err
		}
	}

	if err := bootstrapAdmin(ctx, pool, cfg); err != nil {
		pool.Close()
		return nil, err
	}

	auditRepo := audit.NewRepository(pool)
	authRepo := auth.NewRepository(pool)
	resourceRepo := resources.NewRepository(pool)
	notificationRepo := notifications.NewRepository(pool)
	// Ambient Azure identity (workload identity on AKS, managed identity on
	// Azure hosts, env credentials elsewhere). Shared by the KEK provider and
	// the reader services.
	azureChain := azureauth.NewChain()

	secretCipher := resources.NewSecretCipher(cfg.SecretEncryptionKey)
	if cfg.KEKVaultURL != "" {
		kek, err := resources.NewAzureKeyVaultKEK(cfg.KEKVaultURL, cfg.KEKKeyName, azureChain.Credential())
		if err != nil {
			pool.Close()
			return nil, err
		}
		// 5-minute DEK cache: hot paths skip the per-secret network unwrap
		// and stay far from Key Vault rate limits; DEKs live in memory only.
		cached := resources.NewCachingKEKProvider(kek, 5*time.Minute)
		if cfg.KEKProvider == "azure_key_vault" {
			// Which key version wraps new data keys. Rows wrapped by an older
			// version are moved to it by the migrations below, so a rotated
			// key (to a larger size, say) ends up protecting everything and
			// the old version can be disabled afterwards. Not knowing it
			// only means those rows stay where they are.
			if resolver, ok := kek.(resources.KeyVersionResolver); ok {
				if version, err := resolver.ResolveCurrentKeyVersion(ctx); err != nil {
					log.Printf("key vault KEK: could not determine the current key version, stored secrets stay on the version that wrapped them: %v", err)
				} else {
					log.Printf("key vault KEK: wrapping with key version %s", version)
				}
			}
			secretCipher.UseKEKProvider(cached)
		} else {
			// Vault configured but not active (e.g. rolled back to local):
			// keep vault-wrapped rows readable so the startup migration can
			// rewrap them back.
			secretCipher.RegisterKEKProvider(cached)
		}
	}
	adminStore := NewAdminConfigStore(pool, cfg, secretCipher)
	if err := adminStore.UpgradeSecretSettings(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if err := resourceRepo.UpgradeSecretEncryption(ctx, secretCipher, authRepo); err != nil {
		pool.Close()
		return nil, err
	}
	if err := authRepo.HashPlaintextSessionTokens(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	chainToken := azureChain.TokenSource()
	keyVaultService := keyvault.NewService(keyvault.SettingsProvider{
		ChainToken: keyvault.TokenSource(chainToken),
		Runtime: func(ctx context.Context) (keyvault.RuntimeConfig, error) {
			config, err := adminStore.GetEntraRuntime(ctx)
			if err != nil {
				return keyvault.RuntimeConfig{}, err
			}
			if config.ReaderUseAmbientIdentity {
				// Ignore the stored (login) client secret; the service falls
				// through to the ambient identity chain.
				return keyvault.RuntimeConfig{}, nil
			}
			return keyvault.RuntimeConfig{
				Authority:    config.Authority,
				TenantID:     config.TenantID,
				ClientID:     config.ClientID,
				ClientSecret: config.ClientSecret,
				Configured:   config.TenantID != "" && config.ClientID != "" && config.ClientSecret != "",
			}, nil
		},
		Sources: func(ctx context.Context) ([]keyvault.Source, error) {
			sources, err := adminStore.ListKeyVaultSources(ctx)
			if err != nil {
				return nil, err
			}
			items := make([]keyvault.Source, 0, len(sources))
			for _, source := range sources {
				items = append(items, keyvault.Source{
					Name:         source.Name,
					VaultURL:     source.VaultURL,
					WriteEnabled: source.WriteEnabled,
				})
			}
			return items, nil
		},
	})
	appRegistrationService := appregistrations.NewService(appregistrations.SettingsProvider{
		ChainToken: appregistrations.TokenSource(chainToken),
		Runtime: func(ctx context.Context) (appregistrations.RuntimeConfig, error) {
			config, err := adminStore.GetEntraRuntime(ctx)
			if err != nil {
				return appregistrations.RuntimeConfig{}, err
			}
			if config.ReaderUseAmbientIdentity {
				// Ignore the stored (login) client secret; the service falls
				// through to the ambient identity chain.
				return appregistrations.RuntimeConfig{}, nil
			}
			return appregistrations.RuntimeConfig{
				Authority:    config.Authority,
				TenantID:     config.TenantID,
				ClientID:     config.ClientID,
				ClientSecret: config.ClientSecret,
				Configured:   config.TenantID != "" && config.ClientID != "" && config.ClientSecret != "",
			}, nil
		},
	})

	auditService := audit.NewService(auditRepo)
	authService := auth.NewService(authRepo, auth.Mode(cfg.AuthMode), cfg.EntraDirectRights)
	authService.ConfigureSessionTTLs(cfg.SessionTTL(), cfg.BrowserExtensionSessionTTL())
	notificationService := notifications.NewService(notificationRepo, resourceRepo, authService, adminStore)
	// Expiry digests link straight to the object that is expiring, which needs
	// the workspace origin the recipient actually browses.
	notificationService.ConfigureResourceLinks(cfg.FrontendURL)
	// Invite/reset links are emailed via the notifications SMTP config when
	// available; the link is always returned for manual sharing regardless.
	authService.ConfigureInviteDelivery(notificationService, cfg.FrontendURL)
	resourceService := resources.NewService(resourceRepo, auditService, keyVaultService, appRegistrationService, notificationService, secretCipher, rdpSigningProvider{store: adminStore}, authRepo)
	// "X shared Y with you": resources decides who gained access (it owns the
	// access rules), notifications records and emails it.
	resourceService.ConfigureShareNotifications(authService, notificationService)

	artifactSource, err := artifacts.NewSource(artifacts.Config{
		Source:      cfg.ArtifactsSource,
		Dir:         cfg.ArtifactsDir,
		BaseURL:     cfg.FrontendURL,
		BlobURL:     cfg.ArtifactsBlobURL,
		BlobSAS:     cfg.ArtifactsBlobSAS,
		GitHubRepo:  cfg.ArtifactsGitHubRepo,
		GitHubToken: cfg.ArtifactsGitHubTok,
	})
	if err != nil {
		pool.Close()
		return nil, err
	}
	// For a local store, best-effort create the expected category folders so
	// operators know where to drop builds (no-op on a read-only mount or blob).
	if localSource, ok := artifactSource.(*artifacts.LocalSource); ok {
		localSource.EnsureLayout(append(append([]artifacts.Category{}, artifacts.LauncherCategories...), artifacts.ExtensionCategories...)...)
	}
	artifactService := artifacts.NewService(artifactSource, cfg.ChromeWebStoreURL, cfg.FirefoxExtensionURL, cfg.SafariExtensionURL)

	server := api.NewServer(api.Dependencies{
		Authenticator:    authService,
		Resources:        resourceService,
		KeyVault:         keyVaultService,
		AppRegistrations: appRegistrationService,
		Audit:            auditService,
		FrontendURL:      cfg.FrontendURL,
		AdminConfig:      adminConfigProvider{AdminConfigStore: adminStore},
		LocalGroups:      authService,
		Notifications:    notificationService,
		Artifacts:        artifactService,

		GeneratorPreferences: tools.NewPreferenceStore(pool),
		TrustedProxyHops:     cfg.TrustedProxyHops(),
		AdminGroup:           cfg.EntraAdminGroup,
	})

	application := &App{
		db:      pool,
		handler: server,
	}
	application.startAutomaticKeyVaultSync(adminStore, resourceService, authService)
	return application, nil
}

func (a *App) Handler() *api.Server {
	return a.handler
}

func (a *App) Close() {
	if a.backgroundCancel != nil {
		a.backgroundCancel()
	}
	a.backgroundWG.Wait()
	if a.db != nil {
		a.db.Close()
	}
}
