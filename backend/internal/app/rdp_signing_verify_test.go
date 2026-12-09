package app

// The signing certificate through the settings store, checked against a
// throwaway database. Runs only when VERIFY_DATABASE_URL is set (same pattern
// as the other verify tests).

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/db"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/resources"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRDPSigningCertificateEndToEnd(t *testing.T) {
	dsn := os.Getenv("VERIFY_DATABASE_URL")
	if dsn == "" {
		t.Skip("VERIFY_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	// Closed by Cleanup, not defer: the row cleanup registered below runs
	// after the test function returns and still needs the pool.
	t.Cleanup(pool.Close)
	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cleanup := func() {
		_, _ = pool.Exec(ctx, `delete from admin_settings where key like 'rdp\_signing\_%'`)
	}
	cleanup()
	t.Cleanup(cleanup)

	store := NewAdminConfigStore(pool, Config{}, resources.NewSecretCipher("verify-key"))
	profile := []string{"full address:s:console.coketown.invalid:3389", "authentication level:i:0"}

	if _, err := store.SignRDPProfile(ctx, profile); err == nil {
		t.Fatal("a workspace without a certificate signed a profile")
	}

	// A workspace without a certificate gets one whose key stays on the server.
	if _, err := store.GenerateTestRDPSigningCertificate(ctx); err != nil {
		t.Fatalf("generate: %v", err)
	}
	first, err := store.GetRDPSigningRuntime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Enabled || !first.CertificateConfigured || !first.KeyStaysOnServer {
		t.Fatalf("first certificate: %+v", first)
	}
	var storedPackage string
	if err := pool.QueryRow(ctx, `select value from admin_settings where key = 'rdp_signing_pfx_base64'`).Scan(&storedPackage); err != nil {
		t.Fatal(err)
	}
	if !resources.IsEncryptedForStorage(storedPackage) {
		t.Error("the signing package is stored unencrypted")
	}

	// Asking again keeps the certificate.
	if _, err := store.GenerateTestRDPSigningCertificate(ctx); err != nil {
		t.Fatal(err)
	}
	if again, _ := store.GetRDPSigningRuntime(ctx); again.ThumbprintSHA256 != first.ThumbprintSHA256 {
		t.Error("generating again replaced the certificate")
	}

	signature, err := store.SignRDPProfile(ctx, profile)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if signature.Thumbprint != first.ThumbprintSHA256 || len(signature.Lines) != 3 || !strings.HasPrefix(signature.Lines[2], "signature:s:") {
		t.Errorf("signature of the first certificate: thumbprint %s, %d lines", signature.Thumbprint, len(signature.Lines))
	}

	// A certificate from before the server signed has no mark; it still signs.
	if _, err := pool.Exec(ctx, `delete from admin_settings where key = 'rdp_signing_key_server_only'`); err != nil {
		t.Fatal(err)
	}
	if legacy, _ := store.GetRDPSigningRuntime(ctx); legacy.KeyStaysOnServer {
		t.Error("a certificate without the mark counts as server-only")
	}
	if legacySignature, err := store.SignRDPProfile(ctx, profile); err != nil || legacySignature.Lines[2] != signature.Lines[2] {
		t.Errorf("the certificate from before does not sign as it did: %v", err)
	}

	// Replacing gives a new certificate, marked, and the next signature is its.
	if _, err := store.ReplaceRDPSigningCertificate(ctx); err != nil {
		t.Fatalf("replace: %v", err)
	}
	second, err := store.GetRDPSigningRuntime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.ThumbprintSHA256 == first.ThumbprintSHA256 || !second.KeyStaysOnServer || !second.Enabled {
		t.Fatalf("replaced certificate: %+v", second.View())
	}
	replaced, err := store.SignRDPProfile(ctx, profile)
	if err != nil {
		t.Fatalf("sign with the new certificate: %v", err)
	}
	if replaced.Thumbprint != second.ThumbprintSHA256 || replaced.Lines[2] == signature.Lines[2] {
		t.Error("after the replacement the old certificate still signs")
	}
	public, err := store.GetRDPSigningPublic(ctx)
	if err != nil || public.ThumbprintSHA256 != second.ThumbprintSHA256 || public.LeafCertBase64 != second.LeafCertBase64 {
		t.Errorf("launchers are not told about the new certificate: %v", err)
	}
}
