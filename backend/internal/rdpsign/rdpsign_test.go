package rdpsign

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// windowsVector is one profile as rdpsign.exe signed it.
type windowsVector struct {
	unsigned    []string // the profile's lines before signing
	appended    []string // what rdpsign.exe added
	der         []byte   // the PKCS #7 signature
	signature   []byte   // the RSA signature inside it
	certificate *x509.Certificate
}

func readProfileLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		units := make([]uint16, 0, len(raw)/2)
		for i := 2; i+1 < len(raw); i += 2 {
			units = append(units, binary.LittleEndian.Uint16(raw[i:]))
		}
		text = string(utf16.Decode(units))
	}
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimRight(line, "\r"); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func loadWindowsVector(t *testing.T, name string) windowsVector {
	t.Helper()
	vector := windowsVector{unsigned: readProfileLines(t, "testdata/"+name+".rdp")}
	signed := readProfileLines(t, "testdata/"+name+".signed-by-windows.rdp")
	if len(signed) <= len(vector.unsigned) || !slices.Equal(signed[:len(vector.unsigned)], vector.unsigned) {
		t.Fatalf("%s: the signed file does not start with the unsigned profile", name)
	}
	vector.appended = signed[len(vector.unsigned):]

	last := vector.appended[len(vector.appended)-1]
	if !strings.HasPrefix(last, signaturePrefix) {
		t.Fatalf("%s: last line is not the signature", name)
	}
	blob, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimPrefix(last, signaturePrefix), " ", ""))
	if err != nil {
		t.Fatalf("%s: signature base64: %v", name, err)
	}
	vector.der = blob[12:]

	var envelope signedDataEnvelope
	if rest, err := asn1.Unmarshal(vector.der, &envelope); err != nil || len(rest) != 0 {
		t.Fatalf("%s: signature envelope: %v", name, err)
	}
	var data signedData
	if _, err := asn1.Unmarshal(envelope.Content.Bytes, &data); err != nil {
		t.Fatalf("%s: signed data: %v", name, err)
	}
	if len(data.SignerInfos) != 1 {
		t.Fatalf("%s: %d signers", name, len(data.SignerInfos))
	}
	vector.signature = data.SignerInfos[0].EncryptedDigest
	vector.certificate, err = x509.ParseCertificate(data.Certificates.Bytes)
	if err != nil {
		t.Fatalf("%s: certificate: %v", name, err)
	}
	return vector
}

// "issued" was signed with a 3072-bit certificate issued by a root of its
// own, which is the kind a workspace makes; the others with a 2048-bit
// self-signed one.
var windowsVectors = []string{"plain", "gateway", "full", "issued"}

// The text this package signs is the text Windows signed: the Windows
// signature verifies over it with the certificate's public key.
func TestSignedMessageIsWhatWindowsSigned(t *testing.T) {
	for _, name := range windowsVectors {
		vector := loadWindowsVector(t, name)
		message, added, scope, err := signedMessage(vector.unsigned)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		digest := sha256.Sum256(message)
		if err := rsa.VerifyPKCS1v15(vector.certificate.PublicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], vector.signature); err != nil {
			t.Errorf("%s: the Windows signature does not verify over our message: %v", name, err)
		}
		// The lines before the signature line are the same as well.
		if want := vector.appended[:len(vector.appended)-1]; !slices.Equal(append(added, scope), want) {
			t.Errorf("%s: appended lines\n got  %q\n want %q", name, append(added, scope), want)
		}
	}
}

// Given the same RSA signature, the encoding is byte for byte what Windows
// wrote, and so is the signature line.
func TestEncodingIsWhatWindowsWrote(t *testing.T) {
	for _, name := range windowsVectors {
		vector := loadWindowsVector(t, name)
		der, err := encodeSignedData(vector.certificate, nil, vector.signature)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(der, vector.der) {
			t.Errorf("%s: encoded signature differs from the Windows one", name)
		}
		if got, want := signatureLine(der), vector.appended[len(vector.appended)-1]; got != want {
			t.Errorf("%s: signature line\n got  %.90q\n want %.90q", name, got, want)
		}
	}
}

func TestFullVectorCoversEverySecureSetting(t *testing.T) {
	vector := loadWindowsVector(t, "full")
	scope := vector.appended[len(vector.appended)-2]
	var names []string
	for _, setting := range secureSettings {
		names = append(names, setting.scopeName)
	}
	if want := scopePrefix + strings.Join(names, ","); scope != want {
		t.Errorf("the table of secure settings is not what rdpsign.exe lists\n table   %s\n windows %s", want, scope)
	}
}

func testCertificate(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "Test RDP Publisher"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, key
}

func TestSign(t *testing.T) {
	certificate, key := testCertificate(t)
	profile := []string{
		"full address:s:host.example.invalid:3389",
		"prompt for credentials:i:0",
		"session bpp:i:32",
		"gatewayhostname:s:gw.example.invalid",
		"authentication level:i:0",
		"username:s:someone",
	}
	appended, err := Sign(profile, certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(appended) != 3 {
		t.Fatalf("appended %d lines, want the alternate address, the scope and the signature: %q", len(appended), appended)
	}
	if appended[0] != "alternate full address:s:host.example.invalid:3389" {
		t.Errorf("alternate address line: %q", appended[0])
	}
	// In the table's order, not the profile's; unsigned settings are not named.
	if want := "signscope:s:Full Address,Alternate Full Address,GatewayHostname,Prompt For Credentials,Authentication Level"; appended[1] != want {
		t.Errorf("scope line\n got  %q\n want %q", appended[1], want)
	}

	// The signature verifies over the signed settings and breaks when one changes.
	blob, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimPrefix(appended[2], signaturePrefix), " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	if size := binary.LittleEndian.Uint32(blob[8:12]); int(size) != len(blob)-12 {
		t.Errorf("header length %d, signature is %d bytes", size, len(blob)-12)
	}
	var envelope signedDataEnvelope
	var data signedData
	if _, err := asn1.Unmarshal(blob[12:], &envelope); err != nil {
		t.Fatal(err)
	}
	if _, err := asn1.Unmarshal(envelope.Content.Bytes, &data); err != nil {
		t.Fatal(err)
	}
	signature := data.SignerInfos[0].EncryptedDigest
	verify := func(lines []string) error {
		message, _, _, err := signedMessage(lines)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(message)
		return rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature)
	}
	if err := verify(profile); err != nil {
		t.Errorf("signature does not verify: %v", err)
	}
	moved := slices.Clone(profile)
	moved[3] = "gatewayhostname:s:other.example.invalid"
	if verify(moved) == nil {
		t.Error("the signature still verifies after the gateway changed")
	}
	// A setting outside the signed set may change freely.
	resized := slices.Clone(profile)
	resized[2] = "session bpp:i:16"
	if err := verify(resized); err != nil {
		t.Errorf("an unsigned setting broke the signature: %v", err)
	}

	// The same profile and key give the same lines.
	again, err := Sign(profile, certificate, key)
	if err != nil || !slices.Equal(again, appended) {
		t.Errorf("signing twice gave different lines (err %v)", err)
	}

	// A profile that already names an alternate address keeps it.
	withAlternate := append(slices.Clone(profile), "alternate full address:s:other.example.invalid")
	appended, err = Sign(withAlternate, certificate, key)
	if err != nil || len(appended) != 2 {
		t.Errorf("profile with its own alternate address: %d lines appended, err %v", len(appended), err)
	}
}

// With a chain, the signature carries the chain's certificates next to the
// signing one, in the order of a DER set, and still names the signing
// certificate as the signer.
func TestSignCarriesTheChain(t *testing.T) {
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "Test RDP Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootRaw, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootRaw)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(8),
		Subject:      pkix.Name{CommonName: "Test RDP Publisher issued by the root"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	leafRaw, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafRaw)
	if err != nil {
		t.Fatal(err)
	}

	profile := []string{"full address:s:host.example.invalid:3389"}
	embedded := func(chain ...*x509.Certificate) ([]*x509.Certificate, signerInfo) {
		t.Helper()
		appended, err := Sign(profile, leaf, key, chain...)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimPrefix(appended[len(appended)-1], signaturePrefix), " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		var envelope signedDataEnvelope
		var data signedData
		if _, err := asn1.Unmarshal(blob[12:], &envelope); err != nil {
			t.Fatal(err)
		}
		if _, err := asn1.Unmarshal(envelope.Content.Bytes, &data); err != nil {
			t.Fatal(err)
		}
		certificates, err := x509.ParseCertificates(data.Certificates.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return certificates, data.SignerInfos[0]
	}

	alone, _ := embedded()
	if len(alone) != 1 || !alone[0].Equal(leaf) {
		t.Fatalf("without a chain: %d certificates", len(alone))
	}
	// The signing certificate given again as part of its chain is not doubled.
	for _, chain := range [][]*x509.Certificate{{root}, {root, leaf}, {leaf, root, nil}} {
		both, signer := embedded(chain...)
		if len(both) != 2 {
			t.Fatalf("with a chain: %d certificates", len(both))
		}
		if bytes.Compare(both[0].Raw, both[1].Raw) >= 0 {
			t.Error("the certificates are not in the order of a DER set")
		}
		if !slices.ContainsFunc(both, leaf.Equal) || !slices.ContainsFunc(both, root.Equal) {
			t.Error("the signature does not carry both the signing certificate and its root")
		}
		if signer.IssuerAndSerial.Serial.Cmp(leaf.SerialNumber) != 0 || !bytes.Equal(signer.IssuerAndSerial.Issuer.FullBytes, leaf.RawIssuer) {
			t.Error("the signer is not the signing certificate")
		}
	}
}

func TestSignRefuses(t *testing.T) {
	certificate, key := testCertificate(t)
	_, otherKey := testCertificate(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	address := "full address:s:host.example.invalid"
	for name, test := range map[string]struct {
		lines []string
		key   crypto.Signer
	}{
		"no address":            {[]string{"session bpp:i:32"}, key},
		"setting given twice":   {[]string{address, "Full Address:s:other.example.invalid"}, key},
		"already signed":        {[]string{address, "signscope:s:Full Address"}, key},
		"line break in a value": {[]string{address + "\r\ngatewayhostname:s:evil.example.invalid"}, key},
		"key of another cert":   {[]string{address}, otherKey},
		"not an RSA key":        {[]string{address}, ecKey},
	} {
		if _, err := Sign(test.lines, certificate, test.key); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if _, err := Sign([]string{address}, nil, key); err == nil {
		t.Error("signed without a certificate")
	}
}
