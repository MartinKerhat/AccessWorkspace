package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/appregistrations"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/artifacts"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/audit"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/auth"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/keyvault"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/resources"
)

type ResourceService interface {
	List(ctx context.Context, user auth.User, filter resources.Filter) ([]resources.ResourceSummary, error)
	ExplainVisibleResources(ctx context.Context, user auth.User, filter resources.Filter) ([]resources.VisibleResourceSummary, error)
	Get(ctx context.Context, user auth.User, id string) (resources.Resource, error)
	ListArchived(ctx context.Context, user auth.User) ([]resources.ArchivedResourceSummary, error)
	Create(ctx context.Context, user auth.User, input resources.CreateResourceInput) (resources.Resource, error)
	Update(ctx context.Context, user auth.User, id string, input resources.UpdateResourceInput) (resources.Resource, error)
	Archive(ctx context.Context, user auth.User, id string) error
	Restore(ctx context.Context, user auth.User, id string) error
	ListPasswordOptions(ctx context.Context, user auth.User) ([]resources.ResourceSummary, error)
	ListMentionCandidates(ctx context.Context, user auth.User, query string) ([]resources.MentionCandidate, error)
	ResolveMentions(ctx context.Context, user auth.User, ids []string) ([]resources.MentionTarget, error)
	ListPortalCredentialMatches(ctx context.Context, user auth.User, rawURL string) ([]resources.PortalCredentialMatch, error)
	FillPortalCredential(ctx context.Context, user auth.User, resourceID string, rawURL string) (resources.PortalCredentialFillResult, error)
	GetConnectionCredentialOverride(ctx context.Context, user auth.User, connectionID string) (resources.ConnectionCredentialOverride, error)
	SetConnectionCredentialOverride(ctx context.Context, user auth.User, connectionID string, input resources.ConnectionCredentialOverrideInput) (resources.ConnectionCredentialOverride, error)
	ClearConnectionCredentialOverride(ctx context.Context, user auth.User, connectionID string) error
	Reveal(ctx context.Context, user auth.User, id string) (resources.RevealResult, error)
	Launch(ctx context.Context, user auth.User, id string) (resources.LaunchPayload, error)
	ResolveLaunchTicket(ctx context.Context, ticket string, launcherVersion string) (resources.LaunchPayload, error)
	SyncKeyVault(ctx context.Context, user auth.User, sources []resources.KeyVaultSyncSourceConfig, automatic bool) (resources.KeyVaultSyncResult, error)
	ImportKeyVaultSecrets(ctx context.Context, user auth.User, input resources.KeyVaultImportInput) (resources.KeyVaultImportResult, error)
	ListWritableKeyVaultSources(ctx context.Context, user auth.User) ([]keyvault.Source, error)
	CreateKeyVaultSecret(ctx context.Context, user auth.User, input resources.KeyVaultCreateSecretInput) (resources.Resource, error)
	SetKeyVaultSecretValue(ctx context.Context, user auth.User, id string, input resources.KeyVaultSecretValueInput) (resources.Resource, error)
	ListKeyVaultSecretVersions(ctx context.Context, user auth.User, id string) ([]resources.KeyVaultSecretVersion, error)
	RevealKeyVaultSecretVersion(ctx context.Context, user auth.User, id string, version string) (resources.RevealResult, error)
	UpdateKeyVaultSecretVersionState(ctx context.Context, user auth.User, id string, version string, input resources.KeyVaultSecretStateInput) (resources.Resource, error)
	ImportAppRegistrations(ctx context.Context, user auth.User, input resources.AppRegistrationImportInput) ([]resources.Resource, error)
	SyncAppRegistrations(ctx context.Context, user auth.User, automatic bool) (resources.AppRegistrationSyncResult, error)
	UpdateAppRegistrationNotificationPolicies(ctx context.Context, user auth.User, id string, input resources.AppRegistrationNotificationPolicyUpdateInput) (resources.Resource, error)
}

type AuditService interface {
	Log(ctx context.Context, params audit.LogParams) error
	List(ctx context.Context, filter audit.ListFilter) ([]audit.Event, int, error)
	ListEventTypes(ctx context.Context) ([]string, error)
	RecentForUser(ctx context.Context, userID string, limit int) ([]audit.Event, error)
}

type Dependencies struct {
	Authenticator    auth.Authenticator
	Resources        ResourceService
	KeyVault         KeyVaultService
	AppRegistrations AppRegistrationService
	Audit            AuditService
	FrontendURL      string
	AdminConfig      AdminConfigProvider
	LocalGroups      LocalGroupAdminService
	Notifications    NotificationService
	Artifacts        ArtifactService
	// GeneratorPreferences is optional; without it the preference endpoints
	// answer empty / not found.
	GeneratorPreferences GeneratorPreferenceStore
	// TrustedProxyHops is the number of proxies in front of the backend that
	// append to X-Forwarded-For (see clientIP). Nil when not configured.
	TrustedProxyHops *int
	// AdminGroup is the Microsoft group whose members are workspace
	// administrators. Empty means the default, "ops-admins".
	AdminGroup string
}

// maxRequestBodyBytes caps every API request body.
const maxRequestBodyBytes = 1 << 20

// defaultAdminGroup is the Microsoft group that makes its members workspace
// administrators unless ENTRA_ADMIN_GROUP names another one.
const defaultAdminGroup = "ops-admins"

type AdminConfigService interface {
	Get(ctx context.Context) (any, error)
	GetRuntime(ctx context.Context) (any, error)
	Update(ctx context.Context, input any) (any, error)
	UpdateKeyVaultSyncState(ctx context.Context, payload any) error
	UpdateAppRegistrationSyncState(ctx context.Context, state any) error
	GenerateTestRDPSigningCertificate(ctx context.Context) (any, error)
	ReplaceRDPSigningCertificate(ctx context.Context) (any, error)
}

type RDPSigningPublicConfig struct {
	Enabled               bool   `json:"enabled"`
	CertificateConfigured bool   `json:"certificateConfigured"`
	Subject               string `json:"subject"`
	ThumbprintSHA256      string `json:"thumbprintSha256"`
	LeafCertBase64        string `json:"leafCertBase64"`
	RootCertBase64        string `json:"rootCertBase64"`
}

type RDPSigningPublicProvider interface {
	GetRDPSigningPublic(ctx context.Context) (RDPSigningPublicConfig, error)
}

type AdminConfigProvider interface {
	AdminConfigService
	RDPSigningPublicProvider
}

type NotificationService interface {
	ListForUser(ctx context.Context, userID string, limit int) ([]resources.UserNotification, error)
	ListRecentEmailDeliveries(ctx context.Context, limit int) ([]resources.NotificationDeliveryRecord, error)
	MarkRead(ctx context.Context, userID string, notificationID string) error
	MarkAllRead(ctx context.Context, userID string) (int64, error)
}

type KeyVaultService interface {
	Discover(ctx context.Context) (keyvault.DiscoverResult, error)
	ValidateReference(ctx context.Context, reference string) error
}

type AppRegistrationService interface {
	Discover(ctx context.Context) (appregistrations.DiscoverResult, error)
}

type Server struct {
	authenticator    auth.Authenticator
	resources        ResourceService
	keyVault         KeyVaultService
	appRegistrations AppRegistrationService
	audit            AuditService
	frontendURL      string
	adminGroup       string
	adminConfig      AdminConfigProvider
	localGroups      LocalGroupAdminService
	notifications    NotificationService
	artifacts        ArtifactService

	generatorPreferences GeneratorPreferenceStore

	launcherVersionMu      sync.Mutex
	launcherVersionCached  string
	launcherVersionExpires time.Time

	authLimiter *ipRateLimiter
}

// ArtifactService lists downloadable launcher and browser-extension artifacts.
type ArtifactService interface {
	LauncherDownloads(ctx context.Context) ([]artifacts.Artifact, error)
	ExtensionPackages(ctx context.Context) ([]artifacts.PackageView, error)
	// LauncherReleasesURL is the browsable archive of older launcher builds, or "".
	LauncherReleasesURL() string
	Open(ctx context.Context, category, name string) (io.ReadCloser, *artifacts.ObjectInfo, error)
}

func NewServer(deps Dependencies) *Server {
	trustedProxyHops = trustedProxyHopsUnset
	if deps.TrustedProxyHops != nil && *deps.TrustedProxyHops >= 0 {
		trustedProxyHops = *deps.TrustedProxyHops
	}
	adminGroup := strings.TrimSpace(deps.AdminGroup)
	if adminGroup == "" {
		adminGroup = defaultAdminGroup
	}
	return &Server{
		adminGroup:       adminGroup,
		authenticator:    deps.Authenticator,
		resources:        deps.Resources,
		keyVault:         deps.KeyVault,
		appRegistrations: deps.AppRegistrations,
		audit:            deps.Audit,
		frontendURL:      deps.FrontendURL,
		adminConfig:      deps.AdminConfig,
		localGroups:      deps.LocalGroups,
		notifications:    deps.Notifications,
		artifacts:        deps.Artifacts,

		generatorPreferences: deps.GeneratorPreferences,
		// 20 auth attempts per minute per source IP: generous for humans,
		// a hard brake on scripted guessing. Cross-replica protection is the
		// persistent account lockout in the auth layer.
		authLimiter: newIPRateLimiter(20, time.Minute),
	}
}

// sensitiveAuthPaths are throttled per source IP — the endpoints where an
// attacker submits guessable credentials/tokens.
var sensitiveAuthPaths = map[string]bool{
	"/api/auth/login":                true,
	"/api/auth/invite/accept":        true,
	"/api/auth/vault/unlock":         true,
	"/api/auth/vault/setup":          true,
	"/api/auth/vault/passkey/unlock": true,
}

type LocalGroupAdminService interface {
	ListLocalGroups(ctx context.Context) ([]auth.LocalGroup, error)
	ListUsers(ctx context.Context) ([]auth.UserSummary, error)
	ListDirectory(ctx context.Context) (auth.Directory, error)
	CreateUser(ctx context.Context, input auth.CreateUserInput) (auth.UserAccessDetail, error)
	GetUserAccess(ctx context.Context, id string) (auth.UserAccessDetail, error)
	UpdateUserAccess(ctx context.Context, id string, input auth.UserAccessUpdateInput) (auth.UserAccessDetail, error)
	DeleteUser(ctx context.Context, actor auth.User, id string) (auth.DeleteUserResult, error)
	CreateLocalGroup(ctx context.Context, input auth.LocalGroupInput) error
	UpdateLocalGroup(ctx context.Context, name string, input auth.LocalGroupInput) error
	IssueUserInvite(ctx context.Context, actor auth.User, userID string, purpose string) (auth.UserInvite, error)
	ResetUserPassword(ctx context.Context, actor auth.User, userID string) (auth.UserInvite, error)
	ListUserSessions(ctx context.Context, userID string) ([]auth.SessionInfo, error)
	RevokeUserSession(ctx context.Context, userID, sessionID string) (string, error)
	RevokeAllUserSessions(ctx context.Context, userID string) (int, error)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		s.writeCORS(w)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	s.writeCORS(w)

	if r.URL.Path == "/healthz" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}

	// No request carries more than a form's worth of JSON (the largest is a
	// Key Vault value, 25 KB). A cap keeps a client — signed in or not — from
	// making the server read and parse an arbitrarily large body.
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	}

	if r.Method == http.MethodPost && sensitiveAuthPaths[r.URL.Path] {
		if !s.authLimiter.allow(clientIP(r), time.Now()) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many attempts; try again shortly"})
			return
		}
	}

	// CSRF guard: a state-changing request that authenticates via the session
	// cookie must originate from the frontend. SameSite=Lax already keeps the
	// cookie off cross-site fetches; this is defense in depth. Bearer-authed
	// requests (browser extension) skip it — no browser-attached credential.
	if !s.originAllowed(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request rejected"})
		return
	}

	// Sessions issued during this request (login, SSO callback, invite accept,
	// extension connect-exchange) record the client that opened them.
	r = r.WithContext(auth.WithSessionClient(r.Context(), auth.SessionClient{
		IP:        clientIP(r),
		UserAgent: r.UserAgent(),
	}))

	user, authErr := s.authenticator.CurrentUser(r.Context(), r)

	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/launcher/tickets/"):
		s.handleLaunchTicketResolve(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/launcher/runtime":
		s.handleLauncherRuntime(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/browser-extension/runtime":
		s.handleBrowserExtensionRuntime(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/artifacts/download/"):
		s.handleArtifactDownload(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/launcher/rdp-signing/public":
		s.handleRDPSigningPublic(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/auth/bootstrap":
		s.handleAuthBootstrap(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/login":
		s.handleLogin(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/logout":
		s.handleLogout(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/session/cookie":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleSessionCookieUpgrade(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/password":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleChangePassword(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/invite/accept":
		s.handleAcceptInvite(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/auth/vault":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleVaultStatus(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/vault/setup":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleVaultSetup(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/vault/unlock":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleVaultUnlock(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/vault/passphrase":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleVaultAddPassphrase(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/vault/passkey/setup":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleVaultPasskeySetup(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/vault/passkey/unlock":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleVaultPasskeyUnlock(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/vault/passkey/add":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleVaultPasskeyAdd(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/vault/method/remove":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleVaultMethodRemove(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/vault/method/rename":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleVaultMethodRename(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/vault/lock":
		if !requireAuth(w, user, authErr) {
			return
		}
		if err := s.authenticator.LockVault(r.Context(), requestSessionToken(r)); err != nil {
			writeError(w, err)
			return
		}
		s.auditVault(r, user, audit.EventVaultLocked, "")
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case r.Method == http.MethodPost && r.URL.Path == "/api/tools/certificate":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleGenerateCertificate(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/auth/sessions":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleListOwnSessions(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/sessions/revoke-others":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleRevokeOtherSessions(w, r, user)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/auth/sessions/"):
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleRevokeOwnSession(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/browser-extension-connect-token":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleBrowserExtensionConnectToken(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/browser-extension-connect-exchange":
		s.handleBrowserExtensionConnectExchange(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/auth/me":
		s.handleMe(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/auth/microsoft/start":
		s.handleMicrosoftStart(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/auth/microsoft/callback":
		s.handleMicrosoftCallback(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/api/resources":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleListResources(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/resources":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleCreateResource(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/passwords/options":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handlePasswordOptions(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/mentions/candidates":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleMentionCandidates(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/mentions/resolve":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleResolveMentions(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/browser-extension/portal-match":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleBrowserExtensionPortalMatch(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/browser-extension/portal-fill":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleBrowserExtensionPortalFill(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/audit":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleAuditList(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/admin/config":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleAdminConfig(w, r, user)
	case r.Method == http.MethodPut && r.URL.Path == "/api/admin/config":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleUpdateAdminConfig(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/admin/rdp-signing/test-certificate":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleGenerateRDPSigningTestCertificate(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/admin/rdp-signing/certificate":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleReplaceRDPSigningCertificate(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/directory":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleDirectory(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/admin/local-groups":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleListLocalGroups(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/admin/archived-resources":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleListArchivedResources(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/admin/users":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleListUsers(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/admin/users":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleCreateUser(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/admin/notification-deliveries":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleAdminNotificationDeliveries(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/admin/local-groups":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleCreateLocalGroup(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/keyvault/discover":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleKeyVaultDiscover(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/keyvault/import":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleKeyVaultImport(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/keyvault/sync":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleKeyVaultSync(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/keyvault/writable-sources":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleKeyVaultWritableSources(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/keyvault/secrets":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleKeyVaultCreateSecret(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/appregistrations/discover":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleAppRegistrationDiscover(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/appregistrations/import":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleAppRegistrationImport(w, r, user)
	case r.Method == http.MethodPost && r.URL.Path == "/api/appregistrations/sync":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleAppRegistrationSync(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/me/activity":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleRecentActivity(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/me/generator-preferences":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleListGeneratorPreferences(w, r, user)
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/me/generator-preferences/"):
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleSaveGeneratorPreference(w, r, user)
	case r.Method == http.MethodGet && r.URL.Path == "/api/me/notifications":
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleUserNotifications(w, r, user)
	case strings.HasPrefix(r.URL.Path, "/api/admin/local-groups/"):
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleLocalGroupRoutes(w, r, user)
	case strings.HasPrefix(r.URL.Path, "/api/admin/users/"):
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleAdminUserRoutes(w, r, user)
	case strings.HasPrefix(r.URL.Path, "/api/admin/archived-resources/"):
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleArchivedResourceRoutes(w, r, user)
	case strings.HasPrefix(r.URL.Path, "/api/resources/"):
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleResourceRoutes(w, r, user)
	case strings.HasPrefix(r.URL.Path, "/api/me/notifications/"):
		if !requireAuth(w, user, authErr) {
			return
		}
		s.handleUserNotificationRoutes(w, r, user)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

type keyVaultImportInput struct {
	Description   string               `json:"description"`
	Owner         string               `json:"owner"`
	OwnerTeam     string               `json:"ownerTeam"`
	Environment   string               `json:"environment"`
	Notes         string               `json:"notes"`
	AllowedGroups []string             `json:"allowedGroups"`
	Items         []keyVaultImportItem `json:"items"`

	// Backward-compatible single-item fields.
	VaultURL    string     `json:"vaultUrl"`
	VaultName   string     `json:"vaultName"`
	ObjectName  string     `json:"objectName"`
	SecretID    string     `json:"secretId"`
	ContentType string     `json:"contentType"`
	ExpiresAt   *time.Time `json:"expiresAt"`
}

type keyVaultImportItem struct {
	VaultURL    string     `json:"vaultUrl"`
	VaultName   string     `json:"vaultName"`
	ObjectName  string     `json:"objectName"`
	SecretID    string     `json:"secretId"`
	ContentType string     `json:"contentType"`
	NotBefore   *time.Time `json:"notBefore"`
	ExpiresAt   *time.Time `json:"expiresAt"`
	Enabled     *bool      `json:"enabled"`
}

type keyVaultSyncInput struct {
	Automatic bool `json:"automatic"`
}

type appRegistrationSyncInput struct {
	Automatic bool `json:"automatic"`
}

type keyVaultSourceView struct {
	Name                 string     `json:"name"`
	VaultURL             string     `json:"vaultUrl"`
	SyncEnabled          bool       `json:"syncEnabled"`
	SyncIntervalMinutes  int        `json:"syncIntervalMinutes"`
	AutoImportEnabled    bool       `json:"autoImportEnabled"`
	DefaultOwner         string     `json:"defaultOwner"`
	DefaultOwnerTeam     string     `json:"defaultOwnerTeam"`
	DefaultEnvironment   string     `json:"defaultEnvironment"`
	DefaultDescription   string     `json:"defaultDescription"`
	DefaultNotes         string     `json:"defaultNotes"`
	DefaultAllowedGroups []string   `json:"defaultAllowedGroups"`
	LastSyncedAt         *time.Time `json:"lastSyncedAt"`
	LastSyncStatus       string     `json:"lastSyncStatus"`
	LastSyncError        string     `json:"lastSyncError"`
	LastSyncSummary      string     `json:"lastSyncSummary"`
}

type browserExtensionPortalURLInput struct {
	URL string `json:"url"`
}

type browserExtensionPortalFillInput struct {
	URL        string `json:"url"`
	ResourceID string `json:"resourceId"`
}

type browserExtensionConnectExchangeInput struct {
	Token          string `json:"token"`
	InstallationID string `json:"installationId"`
	// WebAppOrigin is the origin of the page that asked the extension to
	// connect, as the browser reported it to the extension. Extensions older
	// than 0.3.2 do not send it.
	WebAppOrigin string `json:"webAppOrigin"`
}

// requestSessionToken returns the caller's raw session token (cookie first,
// bearer fallback). The vault handlers need the raw token as key material for
// the session-held vault key.
func requestSessionToken(r *http.Request) string {
	return auth.SessionTokenFromRequest(r)
}

// originAllowed implements the CSRF origin check. Only cookie-authenticated,
// non-idempotent requests are constrained; when the browser sends an Origin
// header it must match the configured frontend origin. An absent Origin is
// allowed (non-browser clients; browsers always send it on cross-site POST).
func (s *Server) originAllowed(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	// Requests that present an Authorization header authenticate via that
	// header, not the cookie, so the cookie-origin binding does not apply.
	// A cross-site page cannot attach a custom header without a CORS
	// preflight this server never grants a foreign origin. This matters for
	// the browser extension: its background fetches to a host it holds
	// host-permissions for get the site's cookies attached by the browser,
	// so the plain cookie-present rule below would reject its bearer calls
	// (Origin: chrome-extension://...).
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return true
	}
	// The extension connect exchange authenticates solely by the one-time
	// token in the request body — the session cookie is never consulted — and
	// is called from the extension's own origin with the site cookie attached
	// (see above). CSRF via cookie is moot on this endpoint.
	if r.URL.Path == "/api/auth/browser-extension-connect-exchange" {
		return true
	}
	cookie, err := r.Cookie(auth.SessionCookieName)
	if err != nil || cookie.Value == "" {
		return true
	}
	origin := strings.TrimSuffix(strings.TrimSpace(r.Header.Get("Origin")), "/")
	if origin == "" {
		return true
	}
	return strings.EqualFold(origin, strings.TrimSuffix(strings.TrimSpace(s.frontendURL), "/"))
}

type vaultPasskeyInput struct {
	CredentialID string `json:"credentialId"`
	PRFSalt      string `json:"prfSalt"`
	PRFSecret    string `json:"prfSecret"`
	// Nickname names the device the passkey lives on ("Work laptop") so the
	// management list stays tellable-apart; setup/add only.
	Nickname string `json:"nickname"`
}

func (s *Server) writeCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", s.frontendURL)
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	// Dev runs the SPA on a different port (same site, different origin) —
	// cookie-authenticated fetches there need credentials mode. Prod is
	// same-origin and ignores this.
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	// Defensive headers on the API itself. Responses are JSON, never a
	// document, so the CSP is fully locked down; nosniff stops content-type
	// confusion; HSTS reinforces TLS. The SPA's own CSP lives in nginx.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// API answers carry secrets, session state and audit data; none of it
	// belongs in a browser or proxy cache.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
}

func queryLimit(r *http.Request, fallback int) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return fallback
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit <= 0 {
		return fallback
	}
	return limit
}

func queryOffset(r *http.Request) int {
	offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
	if err != nil || offset < 0 {
		return 0
	}
	return offset
}

func writeError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	message := "internal server error"
	var graphErr appregistrations.RequestError
	if errors.As(err, &graphErr) {
		status = http.StatusBadGateway
		message = graphErr.Message()
		log.Printf("microsoft graph api error: %v", err)
	}
	var keyVaultErr keyvault.RequestError
	if errors.As(err, &keyVaultErr) {
		status = http.StatusBadGateway
		message = keyVaultErr.Error()
		// 409 from Azure on a write: the name belongs to a soft-deleted secret.
		if keyVaultErr.StatusCode == http.StatusConflict {
			status = http.StatusConflict
		}
		log.Printf("key vault api error: %v", err)
	}
	if errors.Is(err, keyvault.ErrInvalidSecret) {
		status = http.StatusBadRequest
		message = err.Error()
	}
	if errors.Is(err, keyvault.ErrSourceNotWritable) {
		status = http.StatusForbidden
		message = err.Error()
	}
	if errors.Is(err, keyvault.ErrSecretExists) {
		status = http.StatusConflict
		message = err.Error()
	}
	if errors.Is(err, resources.ErrVaultLocked) || errors.Is(err, auth.ErrVaultLocked) {
		// 423 Locked: the personal vault needs an unlock in this session;
		// the frontend/extension react by starting the unlock flow.
		writeJSON(w, http.StatusLocked, map[string]string{
			"error": "personal vault is locked",
			"code":  "vault_locked",
		})
		return
	}
	if errors.Is(err, resources.ErrForbidden) {
		status = http.StatusForbidden
		message = "forbidden"
	}
	if errors.Is(err, resources.ErrNotFound) {
		status = http.StatusNotFound
		message = "not found"
	}
	if errors.Is(err, resources.ErrInvalidInput) {
		status = http.StatusBadRequest
		message = err.Error()
	}
	if errors.Is(err, auth.ErrInvalidInput) {
		status = http.StatusBadRequest
		message = "invalid input"
	}
	if errors.Is(err, auth.ErrNotFound) {
		status = http.StatusNotFound
		message = "not found"
	}
	if errors.Is(err, auth.ErrUnauthenticated) {
		status = http.StatusUnauthorized
		message = "unauthenticated"
	}
	if errors.Is(err, auth.ErrBlocked) {
		status = http.StatusForbidden
		message = "user is blocked"
	}
	if errors.Is(err, auth.ErrLockedOut) {
		status = http.StatusTooManyRequests
		message = "too many failed attempts; try again later"
	}
	if status == http.StatusInternalServerError {
		log.Printf("api internal error: %v", err)
	}
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func requireAuth(w http.ResponseWriter, user auth.User, err error) bool {
	if err != nil || user.ID == "" {
		if err != nil {
			writeError(w, err)
			return false
		}
		writeError(w, auth.ErrUnauthenticated)
		return false
	}
	return true
}

func bearerToken(header string) string {
	header = strings.TrimSpace(header)
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return ""
	}
	return strings.TrimSpace(header[7:])
}

func adminString(config any, structField string, jsonField string) string {
	if value, ok := config.(map[string]any); ok {
		if raw, ok := value[jsonField].(string); ok {
			return raw
		}
	}

	reflected := reflect.ValueOf(config)
	if reflected.IsValid() && reflected.Kind() == reflect.Struct {
		field := reflected.FieldByName(structField)
		if field.IsValid() && field.Kind() == reflect.String {
			return field.String()
		}
	}
	return ""
}

func adminBool(config any, structField string, jsonField string) bool {
	if value, ok := config.(map[string]any); ok {
		if raw, ok := value[jsonField].(bool); ok {
			return raw
		}
	}

	reflected := reflect.ValueOf(config)
	if reflected.IsValid() && reflected.Kind() == reflect.Struct {
		field := reflected.FieldByName(structField)
		if field.IsValid() && field.Kind() == reflect.Bool {
			return field.Bool()
		}
	}
	return false
}
