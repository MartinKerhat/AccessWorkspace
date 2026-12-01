package app

import (
	"testing"
	"time"
)

func baseValidConfig() Config {
	return Config{
		AppEnv:              "",
		AuthMode:            "dev",
		SecretEncryptionKey: "a-unique-strong-key",
		ArtifactsSource:     "local",
		ArtifactsDir:        "/data/downloads",
	}
}

func TestValidate_OK(t *testing.T) {
	if err := baseValidConfig().Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
}

func TestValidate_MissingEncryptionKey(t *testing.T) {
	cfg := baseValidConfig()
	cfg.SecretEncryptionKey = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when RESOURCE_SECRET_KEY is empty")
	}
}

func TestValidate_RejectsLegacyDevKey(t *testing.T) {
	cfg := baseValidConfig()
	cfg.SecretEncryptionKey = legacyDevSecretKey
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when using the legacy shared dev key")
	}
}

func TestValidate_KEKProvider(t *testing.T) {
	cfg := baseValidConfig()
	cfg.KEKProvider = "local"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected local provider to validate, got: %v", err)
	}

	cfg.KEKProvider = "azure_key_vault"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when azure_key_vault has no vault URL")
	}
	cfg.KEKVaultURL = "https://kvexample.vault.azure.net"
	cfg.KEKKeyName = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when azure_key_vault has no key name")
	}
	cfg.KEKKeyName = "access-workspace-kek"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid azure_key_vault config, got: %v", err)
	}

	cfg.KEKProvider = "vault"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for unknown KEK provider")
	}
}

func TestValidate_OnlyDevelopmentAllowsSeedAndReset(t *testing.T) {
	for _, env := range []string{"development", "Development", " DEVELOPMENT "} {
		cfg := baseValidConfig()
		cfg.AppEnv = env
		cfg.SeedOnStart = true
		cfg.ResetDBOnStart = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("APP_ENV=%q should allow seed/reset, got: %v", env, err)
		}
	}
}

func TestValidate_EveryOtherEnvForbidsSeedAndReset(t *testing.T) {
	// An unset APP_ENV counts too: a deployment that never said what it is
	// must not be seeded or wiped.
	for _, env := range []string{"", "production", "Production", "PRODUCTION", "staging", "preprod", "ci", "test", "dev"} {
		cfg := baseValidConfig()
		cfg.AppEnv = env

		cfg.SeedOnStart = true
		if err := cfg.Validate(); err == nil {
			t.Fatalf("APP_ENV=%q: expected error for SEED_ON_START", env)
		}

		cfg.SeedOnStart = false
		cfg.ResetDBOnStart = true
		if err := cfg.Validate(); err == nil {
			t.Fatalf("APP_ENV=%q: expected error for RESET_DB_ON_START", env)
		}

		cfg.ResetDBOnStart = false
		if err := cfg.Validate(); err != nil {
			t.Fatalf("APP_ENV=%q: expected a valid config without the two flags, got: %v", env, err)
		}
	}
}

func TestValidate_BootstrapAdminConsistency(t *testing.T) {
	cfg := baseValidConfig()

	cfg.BootstrapAdminUser = "admin"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error: username set without password")
	}

	cfg.BootstrapAdminPass = "short"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error: password too short")
	}

	cfg.BootstrapAdminPass = "long-enough-password"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config with bootstrap admin, got: %v", err)
	}
}

func TestValidate_ArtifactsSource(t *testing.T) {
	cfg := baseValidConfig()
	cfg.ArtifactsSource = "sftp"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for unknown ARTIFACTS_SOURCE")
	}

	cfg = baseValidConfig()
	cfg.ArtifactsSource = "blob"
	cfg.ArtifactsBlobURL = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error: blob source without container URL")
	}
	cfg.ArtifactsBlobURL = "https://acct.blob.core.windows.net/artifacts"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid blob config, got: %v", err)
	}

	cfg = baseValidConfig()
	cfg.ArtifactsSource = "local"
	cfg.ArtifactsDir = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error: local source without dir")
	}
}

func TestValidate_SessionTTLs(t *testing.T) {
	base := baseValidConfig()
	if err := base.Validate(); err != nil {
		t.Fatalf("baseline must validate: %v", err)
	}
	if base.SessionTTL() != 0 || base.BrowserExtensionSessionTTL() != 0 {
		t.Fatalf("empty TTLs must report 0 (use default)")
	}

	ok := baseValidConfig()
	ok.SessionTTLRaw = "8h"
	ok.BrowserExtensionSessionTTLRaw = "168h"
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid TTLs rejected: %v", err)
	}
	if ok.SessionTTL() != 8*time.Hour || ok.BrowserExtensionSessionTTL() != 168*time.Hour {
		t.Fatalf("parsed TTLs wrong: %v %v", ok.SessionTTL(), ok.BrowserExtensionSessionTTL())
	}

	for _, raw := range []string{"abc", "30", "-1h", "10s"} {
		bad := baseValidConfig()
		bad.SessionTTLRaw = raw
		if err := bad.Validate(); err == nil {
			t.Errorf("SESSION_TTL=%q must be rejected", raw)
		}
		bad = baseValidConfig()
		bad.BrowserExtensionSessionTTLRaw = raw
		if err := bad.Validate(); err == nil {
			t.Errorf("BROWSER_EXTENSION_SESSION_TTL=%q must be rejected", raw)
		}
	}
}

func TestValidate_EntraRequiresCredentials(t *testing.T) {
	cfg := baseValidConfig()
	cfg.AuthMode = "entra"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when AUTH_MODE=entra without Entra credentials")
	}

	cfg.EntraTenantID = "tenant"
	cfg.EntraClientID = "client"
	cfg.EntraClientSecret = "secret"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid entra config, got: %v", err)
	}
}

func TestTrustedProxyHopsSetting(t *testing.T) {
	cfg := baseValidConfig()
	if cfg.TrustedProxyHops() != nil {
		t.Fatal("an unset TRUSTED_PROXY_HOPS must read as not configured")
	}
	for raw, want := range map[string]int{"0": 0, "1": 1, "3": 3} {
		cfg.TrustedProxyHopsRaw = raw
		if err := cfg.Validate(); err != nil {
			t.Fatalf("TRUSTED_PROXY_HOPS=%q refused: %v", raw, err)
		}
		if got := cfg.TrustedProxyHops(); got == nil || *got != want {
			t.Fatalf("TRUSTED_PROXY_HOPS=%q read as %v, want %d", raw, got, want)
		}
	}
	for _, raw := range []string{"-1", "many", "1.5", "11"} {
		cfg.TrustedProxyHopsRaw = raw
		if err := cfg.Validate(); err == nil {
			t.Fatalf("TRUSTED_PROXY_HOPS=%q accepted", raw)
		}
	}
}

func TestWarningsNeverBlockStartup(t *testing.T) {
	cfg := baseValidConfig() // short key, no proxy setting
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a configuration that only earns warnings must stay valid: %v", err)
	}
	if got := len(cfg.Warnings()); got != 2 {
		t.Fatalf("expected warnings for the proxy setting and the short key, got %d: %v", got, cfg.Warnings())
	}

	cfg.TrustedProxyHopsRaw = "1"
	cfg.SecretEncryptionKey = "0123456789abcdef0123456789abcdef"
	if got := cfg.Warnings(); len(got) != 0 {
		t.Fatalf("expected no warnings, got %v", got)
	}

	cfg.AuthMode = "entra"
	cfg.EntraTenantID = "common"
	if got := cfg.Warnings(); len(got) != 1 {
		t.Fatalf("expected one warning for the shared tenant, got %v", got)
	}
}
