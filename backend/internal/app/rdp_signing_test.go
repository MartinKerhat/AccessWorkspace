package app

import (
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/rdpsign"
)

// A generated package has to be one the server can open again and sign with:
// that is the only use the key has.
func TestGeneratedSigningPackageSignsProfiles(t *testing.T) {
	generated, err := generateTestRDPSigningPackage()
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{
		"rdp_signing_enabled":           "true",
		"rdp_signing_subject":           generated.Subject,
		"rdp_signing_thumbprint_sha256": generated.ThumbprintSHA256,
		"rdp_signing_pfx_base64":        generated.PFXBase64,
		"rdp_signing_pfx_password":      generated.PFXPassword,
		"rdp_signing_leaf_cert_base64":  generated.LeafCertBase64,
		"rdp_signing_root_cert_base64":  generated.RootCertBase64,
		"rdp_signing_generated_at":      generated.GeneratedAt.Format(time.RFC3339),
		"rdp_signing_key_server_only":   "true",
	}
	config := rdpSigningRuntimeFromSettings(settings)
	if !config.CertificateConfigured || !config.KeyStaysOnServer {
		t.Fatalf("settings of a new certificate read as %+v", config)
	}
	if !isManagedTestRDPSigningSubject(config.Subject) {
		t.Fatalf("subject %q is not the managed one", config.Subject)
	}

	signer, err := loadRDPProfileSigner(config)
	if err != nil {
		t.Fatal(err)
	}
	if signer.thumbprint != config.ThumbprintSHA256 {
		t.Errorf("thumbprint of the package %s, stored %s", signer.thumbprint, config.ThumbprintSHA256)
	}
	if bits := signer.certificate.PublicKey.(*rsa.PublicKey).N.BitLen(); bits != rdpSigningKeyBits {
		t.Errorf("signing key has %d bits", bits)
	}
	if base64.StdEncoding.EncodeToString(signer.certificate.Raw) != config.LeafCertBase64 {
		t.Error("the package's certificate is not the published one")
	}
	if again, err := loadRDPProfileSigner(config); err != nil || again != signer {
		t.Errorf("the opened package was not kept: %v", err)
	}

	if len(signer.chain) != 1 || base64.StdEncoding.EncodeToString(signer.chain[0].Raw) != config.RootCertBase64 {
		t.Errorf("the package's chain is not the published root: %d certificates", len(signer.chain))
	}

	lines, err := rdpsign.Sign([]string{"full address:s:console.coketown.invalid:3389", "authentication level:i:0"}, signer.certificate, signer.key, signer.chain...)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "signscope:s:") || !strings.HasPrefix(lines[2], "signature:s:") {
		t.Errorf("signed lines: %q", lines)
	}

	view := rdpSigningViewFromSettings(settings)
	if view.ValidUntil == nil || !view.KeyStaysOnServer {
		t.Fatalf("view of a new certificate: %+v", view)
	}
	if years := view.ValidUntil.Sub(generated.GeneratedAt).Hours() / (24 * 365); years < 2.9 || years > 3.1 {
		t.Errorf("signing certificate valid for %.1f years", years)
	}

	// A certificate from before the server signed has no mark.
	delete(settings, "rdp_signing_key_server_only")
	if rdpSigningRuntimeFromSettings(settings).KeyStaysOnServer {
		t.Error("a certificate without the mark counts as server-only")
	}
}
