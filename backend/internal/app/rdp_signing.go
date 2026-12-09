package app

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/rdpsign"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/resources"
)

// rdpSigningKeyBits is the size of the keys of a new signing certificate and
// its root.
const rdpSigningKeyBits = 3072

type RDPSigningConfigView struct {
	Enabled               bool   `json:"enabled"`
	CertificateConfigured bool   `json:"certificateConfigured"`
	Subject               string `json:"subject"`
	ThumbprintSHA256      string `json:"thumbprintSha256"`
	// KeyStaysOnServer is false for a certificate from before the server
	// signed profiles itself: launchers received its key.
	KeyStaysOnServer bool       `json:"keyStaysOnServer"`
	GeneratedAt      *time.Time `json:"generatedAt,omitempty"`
	ValidUntil       *time.Time `json:"validUntil,omitempty"`
}

type RDPSigningRuntimeConfig struct {
	Enabled               bool
	CertificateConfigured bool
	Subject               string
	ThumbprintSHA256      string
	PFXBase64             string
	PFXPassword           string
	LeafCertBase64        string
	RootCertBase64        string
	KeyStaysOnServer      bool
}

type RDPSigningPublicConfig struct {
	Enabled               bool   `json:"enabled"`
	CertificateConfigured bool   `json:"certificateConfigured"`
	Subject               string `json:"subject"`
	ThumbprintSHA256      string `json:"thumbprintSha256"`
	LeafCertBase64        string `json:"leafCertBase64"`
	RootCertBase64        string `json:"rootCertBase64"`
}

func (s *AdminConfigStore) GetRDPSigningRuntime(ctx context.Context) (RDPSigningRuntimeConfig, error) {
	settings, err := s.loadSettings(ctx)
	if err != nil {
		return RDPSigningRuntimeConfig{}, err
	}
	return rdpSigningRuntimeFromSettings(settings), nil
}

func (s *AdminConfigStore) GetRDPSigningPublic(ctx context.Context) (RDPSigningPublicConfig, error) {
	settings, err := s.loadSettings(ctx)
	if err != nil {
		return RDPSigningPublicConfig{}, err
	}
	config := rdpSigningRuntimeFromSettings(settings)
	return RDPSigningPublicConfig{
		Enabled:               config.Enabled,
		CertificateConfigured: config.CertificateConfigured,
		Subject:               config.Subject,
		ThumbprintSHA256:      config.ThumbprintSHA256,
		LeafCertBase64:        config.LeafCertBase64,
		RootCertBase64:        config.RootCertBase64,
	}, nil
}

// GenerateTestRDPSigningCertificate gives the workspace a signing certificate
// when it has none. A workspace that has one keeps it.
func (s *AdminConfigStore) GenerateTestRDPSigningCertificate(ctx context.Context) (any, error) {
	settings, err := s.loadSettings(ctx)
	if err != nil {
		return nil, err
	}
	if existing := rdpSigningRuntimeFromSettings(settings); existing.CertificateConfigured && isManagedTestRDPSigningSubject(existing.Subject) {
		return rdpSigningViewFromSettings(settings), nil
	}
	return s.storeNewRDPSigningCertificate(ctx)
}

// ReplaceRDPSigningCertificate makes a new signing certificate in place of
// the current one. The new key never leaves the server. Every Windows machine
// has to trust the new publisher once, which its launcher asks for at the next
// connection.
func (s *AdminConfigStore) ReplaceRDPSigningCertificate(ctx context.Context) (any, error) {
	return s.storeNewRDPSigningCertificate(ctx)
}

func (s *AdminConfigStore) storeNewRDPSigningCertificate(ctx context.Context) (any, error) {
	packageData, err := generateTestRDPSigningPackage()
	if err != nil {
		return nil, err
	}

	items := map[string]string{
		"rdp_signing_enabled":           "true",
		"rdp_signing_subject":           packageData.Subject,
		"rdp_signing_thumbprint_sha256": packageData.ThumbprintSHA256,
		"rdp_signing_pfx_base64":        packageData.PFXBase64,
		"rdp_signing_pfx_password":      packageData.PFXPassword,
		"rdp_signing_leaf_cert_base64":  packageData.LeafCertBase64,
		"rdp_signing_root_cert_base64":  packageData.RootCertBase64,
		"rdp_signing_generated_at":      packageData.GeneratedAt.Format(time.RFC3339),
		"rdp_signing_key_server_only":   "true",
	}
	// One transaction: half a certificate (a new thumbprint with the old key)
	// would sign profiles no machine accepts.
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for key, value := range items {
		stored, err := s.encryptSetting(ctx, key, value)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `
			insert into admin_settings (key, value, updated_at)
			values ($1, $2, now())
			on conflict (key) do update
			set value = excluded.value, updated_at = now()
		`, key, stored); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	settings, err := s.loadSettings(ctx)
	if err != nil {
		return nil, err
	}
	return rdpSigningViewFromSettings(settings), nil
}

// rdpProfileSigner is the signing certificate and key as read from the stored
// package. It is kept between launches so the package is not unpacked for
// every connection; source tells a replaced certificate apart.
type rdpProfileSigner struct {
	source      [sha256.Size]byte
	certificate *x509.Certificate
	chain       []*x509.Certificate
	key         crypto.Signer
	thumbprint  string
}

var rdpProfileSigners struct {
	sync.Mutex
	current *rdpProfileSigner
}

func loadRDPProfileSigner(config RDPSigningRuntimeConfig) (*rdpProfileSigner, error) {
	source := sha256.Sum256([]byte(config.PFXBase64 + "\x00" + config.PFXPassword))
	rdpProfileSigners.Lock()
	defer rdpProfileSigners.Unlock()
	if current := rdpProfileSigners.current; current != nil && current.source == source {
		return current, nil
	}

	pfx, err := base64.StdEncoding.DecodeString(config.PFXBase64)
	if err != nil {
		return nil, fmt.Errorf("decode rdp signing package: %w", err)
	}
	privateKey, certificate, chain, err := pkcs12.DecodeChain(pfx, config.PFXPassword)
	if err != nil {
		return nil, fmt.Errorf("open rdp signing package: %w", err)
	}
	key, ok := privateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("the rdp signing package holds a key that cannot sign")
	}
	sum := sha1.Sum(certificate.Raw)
	signer := &rdpProfileSigner{
		source:      source,
		certificate: certificate,
		chain:       chain,
		key:         key,
		thumbprint:  strings.ToUpper(hex.EncodeToString(sum[:])),
	}
	rdpProfileSigners.current = signer
	return signer, nil
}

// SignRDPProfile signs an .rdp profile with the workspace's signing
// certificate and returns the lines to append to it.
func (s *AdminConfigStore) SignRDPProfile(ctx context.Context, profileLines []string) (resources.RDPProfileSignature, error) {
	settings, err := s.loadSettings(ctx)
	if err != nil {
		return resources.RDPProfileSignature{}, err
	}
	config := rdpSigningRuntimeFromSettings(settings)
	if !config.Enabled || !config.CertificateConfigured {
		return resources.RDPProfileSignature{}, errors.New("rdp signing is not set up")
	}
	signer, err := loadRDPProfileSigner(config)
	if err != nil {
		return resources.RDPProfileSignature{}, err
	}
	lines, err := rdpsign.Sign(profileLines, signer.certificate, signer.key, signer.chain...)
	if err != nil {
		return resources.RDPProfileSignature{}, err
	}
	return resources.RDPProfileSignature{
		Lines:      lines,
		Subject:    config.Subject,
		Thumbprint: signer.thumbprint,
	}, nil
}

func (c RDPSigningRuntimeConfig) View() RDPSigningConfigView {
	return RDPSigningConfigView{
		Enabled:               c.Enabled,
		CertificateConfigured: c.CertificateConfigured,
		Subject:               c.Subject,
		ThumbprintSHA256:      c.ThumbprintSHA256,
		KeyStaysOnServer:      c.KeyStaysOnServer,
	}
}

func rdpSigningRuntimeFromSettings(settings map[string]string) RDPSigningRuntimeConfig {
	config := RDPSigningRuntimeConfig{
		Enabled:          settings["rdp_signing_enabled"] == "true",
		Subject:          strings.TrimSpace(settings["rdp_signing_subject"]),
		ThumbprintSHA256: strings.ToUpper(strings.TrimSpace(settings["rdp_signing_thumbprint_sha256"])),
		PFXBase64:        strings.TrimSpace(settings["rdp_signing_pfx_base64"]),
		PFXPassword:      strings.TrimSpace(settings["rdp_signing_pfx_password"]),
		LeafCertBase64:   strings.TrimSpace(settings["rdp_signing_leaf_cert_base64"]),
		RootCertBase64:   strings.TrimSpace(settings["rdp_signing_root_cert_base64"]),
		KeyStaysOnServer: settings["rdp_signing_key_server_only"] == "true",
	}
	config.CertificateConfigured = config.Subject != "" &&
		config.ThumbprintSHA256 != "" &&
		config.PFXBase64 != "" &&
		config.PFXPassword != "" &&
		config.LeafCertBase64 != "" &&
		config.RootCertBase64 != ""
	return config
}

func rdpSigningViewFromSettings(settings map[string]string) RDPSigningConfigView {
	config := rdpSigningRuntimeFromSettings(settings)
	view := config.View()
	if raw := strings.TrimSpace(settings["rdp_signing_generated_at"]); raw != "" {
		if generatedAt, err := time.Parse(time.RFC3339, raw); err == nil {
			view.GeneratedAt = &generatedAt
		}
	}
	if der, err := base64.StdEncoding.DecodeString(config.LeafCertBase64); err == nil && len(der) > 0 {
		if leaf, err := x509.ParseCertificate(der); err == nil {
			validUntil := leaf.NotAfter.UTC()
			view.ValidUntil = &validUntil
		}
	}
	return view
}

type generatedRDPSigningPackage struct {
	Subject          string
	ThumbprintSHA256 string
	PFXBase64        string
	PFXPassword      string
	LeafCertBase64   string
	RootCertBase64   string
	GeneratedAt      time.Time
}

// generateTestRDPSigningPackage makes a root certificate and, signed by it,
// the certificate profiles are signed with. The package it returns stays in
// the workspace's settings, encrypted.
//
// The signing certificate is valid for three years and its root for five.
// Each replacement asks every Windows machine to trust a new publisher, and a
// key that does not leave the server has no reason to be replaced often.
func generateTestRDPSigningPackage() (generatedRDPSigningPackage, error) {
	now := time.Now().UTC()
	rootKey, err := rsa.GenerateKey(rand.Reader, rdpSigningKeyBits)
	if err != nil {
		return generatedRDPSigningPackage{}, fmt.Errorf("generate root key: %w", err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, rdpSigningKeyBits)
	if err != nil {
		return generatedRDPSigningPackage{}, fmt.Errorf("generate signing key: %w", err)
	}

	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject: pkix.Name{
			CommonName:   "Access Workspace Test RDP Root",
			Organization: []string{"Access Workspace"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		return generatedRDPSigningPackage{}, fmt.Errorf("create root certificate: %w", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return generatedRDPSigningPackage{}, fmt.Errorf("parse root certificate: %w", err)
	}

	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(now.Add(time.Second).UnixNano()),
		Subject: pkix.Name{
			CommonName:   "Access Workspace Test RDP Publisher",
			Organization: []string{"Access Workspace"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(3, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		return generatedRDPSigningPackage{}, fmt.Errorf("create signing certificate: %w", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return generatedRDPSigningPackage{}, fmt.Errorf("parse signing certificate: %w", err)
	}

	password := randomPassword(24)
	pfxBytes, err := pkcs12.Modern2023.Encode(leafKey, leafCert, []*x509.Certificate{rootCert}, password)
	if err != nil {
		return generatedRDPSigningPackage{}, fmt.Errorf("encode signing package: %w", err)
	}
	sum := sha1.Sum(leafDER)
	thumbprint := strings.ToUpper(hex.EncodeToString(sum[:]))

	return generatedRDPSigningPackage{
		Subject:          leafCert.Subject.String(),
		ThumbprintSHA256: thumbprint,
		PFXBase64:        base64.StdEncoding.EncodeToString(pfxBytes),
		PFXPassword:      password,
		LeafCertBase64:   base64.StdEncoding.EncodeToString(leafDER),
		RootCertBase64:   base64.StdEncoding.EncodeToString(rootDER),
		GeneratedAt:      now,
	}, nil
}

func isManagedTestRDPSigningSubject(subject string) bool {
	return strings.TrimSpace(subject) == "CN=Access Workspace Test RDP Publisher,O=Access Workspace"
}

func randomPassword(length int) string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	if length <= 0 {
		length = 24
	}
	buffer := make([]byte, length)
	if _, err := rand.Read(buffer); err != nil {
		return fmt.Sprintf("aw-%d", time.Now().UnixNano())
	}
	for i := range buffer {
		buffer[i] = alphabet[int(buffer[i])%len(alphabet)]
	}
	return string(buffer)
}
