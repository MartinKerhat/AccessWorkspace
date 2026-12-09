// Package rdpsign signs Remote Desktop (.rdp) profiles the way Windows'
// rdpsign.exe does, so that the signing key can stay on the server.
//
// A signature covers a fixed set of settings (address, gateway, security
// negotiation, redirections and the like), not the whole file. The signed
// text is each of those settings that the profile has, in the fixed order
// below, one per line, followed by a "signscope" line that names them. It is
// encoded as UTF-16LE with CR LF line ends and a closing NUL, hashed with
// SHA-256 and signed with RSA (PKCS #1 v1.5). The result travels as a
// detached PKCS #7 SignedData without signed attributes, behind a 12-byte
// header, in base64. The SignedData carries the signing certificate and the
// certificates of its chain.
//
// With no signed attributes there is no timestamp in the signature, so the
// same profile and key always give the same bytes. The tests use that: they
// compare this package with files signed by rdpsign.exe.
package rdpsign

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"unicode/utf16"
)

// secureSettings are the settings a signature covers, in the order
// rdpsign.exe lists them (read from its output on Windows 11, build 26200).
// key is the setting's name in a profile line, lower case; scopeName is how
// the signscope line spells it.
var secureSettings = []struct{ key, scopeName string }{
	{"full address", "Full Address"},
	{"alternate full address", "Alternate Full Address"},
	{"pcb", "PCB"},
	{"use redirection server name", "Use Redirection Server Name"},
	{"server port", "Server Port"},
	{"negotiate security layer", "Negotiate Security Layer"},
	{"enablecredsspsupport", "EnableCredSspSupport"},
	{"disableconnectionsharing", "DisableConnectionSharing"},
	{"autoreconnection enabled", "AutoReconnection Enabled"},
	{"gatewayhostname", "GatewayHostname"},
	{"gatewayusagemethod", "GatewayUsageMethod"},
	{"gatewayprofileusagemethod", "GatewayProfileUsageMethod"},
	{"gatewaycredentialssource", "GatewayCredentialsSource"},
	{"support url", "Support URL"},
	{"promptcredentialonce", "PromptCredentialOnce"},
	{"pre-authentication server address", "Pre-authentication server address"},
	{"alternate shell", "Alternate Shell"},
	{"shell working directory", "Shell Working Directory"},
	{"remoteapplicationprogram", "RemoteApplicationProgram"},
	{"remoteapplicationexpandworkingdir", "RemoteApplicationExpandWorkingdir"},
	{"remoteapplicationmode", "RemoteApplicationMode"},
	{"remoteapplicationguid", "RemoteApplicationGuid"},
	{"remoteapplicationname", "RemoteApplicationName"},
	{"remoteapplicationicon", "RemoteApplicationIcon"},
	{"remoteapplicationfile", "RemoteApplicationFile"},
	{"remoteapplicationfileextensions", "RemoteApplicationFileExtensions"},
	{"remoteapplicationcmdline", "RemoteApplicationCmdLine"},
	{"remoteapplicationexpandcmdline", "RemoteApplicationExpandCmdLine"},
	{"prompt for credentials", "Prompt For Credentials"},
	{"authentication level", "Authentication Level"},
	{"audiomode", "AudioMode"},
	{"redirectdrives", "RedirectDrives"},
	{"redirectprinters", "RedirectPrinters"},
	{"redirectcomports", "RedirectCOMPorts"},
	{"redirectsmartcards", "RedirectSmartCards"},
	{"redirectposdevices", "RedirectPOSDevices"},
	{"redirectclipboard", "RedirectClipboard"},
	{"devicestoredirect", "DevicesToRedirect"},
	{"drivestoredirect", "DrivesToRedirect"},
	{"loadbalanceinfo", "LoadBalanceInfo"},
	{"redirectdirectx", "RedirectDirectX"},
	{"rdgiskdcproxy", "RDGIsKDCProxy"},
	{"kdcproxyname", "KDCProxyName"},
	{"enablerdsaadauth", "EnableRdsAadAuth"},
	{"redirectwebauthn", "RedirectWebAuthn"},
}

const (
	scopePrefix     = "signscope:s:"
	signaturePrefix = "signature:s:"
	// The signature line carries its base64 in groups of this many
	// characters, each followed by two spaces.
	signatureGroup = 64
)

// Sign returns the lines to append to a profile to make it a signed one, in
// order: the "alternate full address" line when the profile has a full
// address and no alternate (rdpsign.exe adds it, and it is part of what is
// signed), the signscope line and the signature line.
//
// profileLines are the lines of the profile, without line ends. Lines for
// settings outside the signed set are ignored here; they stay unsigned and
// the client applies them as written.
//
// chain holds the certificates above the signing one, up to its root. They
// travel inside the signature, as they do when rdpsign.exe signs on a machine
// that knows them.
func Sign(profileLines []string, certificate *x509.Certificate, key crypto.Signer, chain ...*x509.Certificate) ([]string, error) {
	if certificate == nil || key == nil {
		return nil, errors.New("rdp signing needs a certificate and its key")
	}
	publicKey, ok := key.Public().(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("rdp signing needs an RSA key")
	}
	if certKey, ok := certificate.PublicKey.(*rsa.PublicKey); !ok || !certKey.Equal(publicKey) {
		return nil, errors.New("the rdp signing key does not belong to the certificate")
	}

	message, added, scope, err := signedMessage(profileLines)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(message)
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("sign rdp profile: %w", err)
	}
	der, err := encodeSignedData(certificate, chain, signature)
	if err != nil {
		return nil, err
	}
	return append(added, scope, signatureLine(der)), nil
}

// signedMessage builds the bytes a signature is made over. It also returns
// the line rdpsign.exe would add to the profile (none or the alternate
// address) and the signscope line.
func signedMessage(profileLines []string) (message []byte, added []string, scope string, err error) {
	lines := map[string]string{}
	for _, line := range profileLines {
		if strings.ContainsAny(line, "\r\n\x00") {
			return nil, nil, "", errors.New("an rdp profile line contains a line break")
		}
		name, _, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "signscope" || key == "signature" {
			return nil, nil, "", errors.New("the rdp profile is already signed")
		}
		if _, twice := lines[key]; twice {
			return nil, nil, "", fmt.Errorf("the rdp profile sets %q twice", key)
		}
		lines[key] = line
	}
	full, ok := lines["full address"]
	if !ok {
		return nil, nil, "", errors.New("the rdp profile has no full address")
	}
	if _, has := lines["alternate full address"]; !has {
		alternate := "alternate " + full
		lines["alternate full address"] = alternate
		added = append(added, alternate)
	}

	var signed []string
	var names []string
	for _, setting := range secureSettings {
		if line, ok := lines[setting.key]; ok {
			signed = append(signed, line)
			names = append(names, setting.scopeName)
		}
	}
	scope = scopePrefix + strings.Join(names, ",")
	text := strings.Join(append(signed, scope), "\r\n") + "\r\n\x00"

	units := utf16.Encode([]rune(text))
	message = make([]byte, 0, len(units)*2)
	for _, unit := range units {
		message = append(message, byte(unit), byte(unit>>8))
	}
	return message, added, scope, nil
}

var (
	oidData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidSHA256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSA        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
)

// The PKCS #7 structures, limited to what rdpsign.exe writes: one SHA-256
// digest, no enclosed content, the certificates, one signer identified by
// issuer and serial number, no attributes.
type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue
}

type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type signerInfo struct {
	Version             int
	IssuerAndSerial     issuerAndSerial
	DigestAlgorithm     algorithmIdentifier
	EncryptionAlgorithm algorithmIdentifier
	EncryptedDigest     []byte
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
}

type signedData struct {
	Version          int
	DigestAlgorithms []algorithmIdentifier `asn1:"set"`
	ContentInfo      contentInfo
	Certificates     asn1.RawValue
	SignerInfos      []signerInfo `asn1:"set"`
}

type signedDataEnvelope struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue
}

func encodeSignedData(certificate *x509.Certificate, chain []*x509.Certificate, signature []byte) ([]byte, error) {
	// The certificates are a DER set: ordered by their encoding, not by
	// their place in the chain.
	encodings := [][]byte{certificate.Raw}
	for _, link := range chain {
		if link != nil && !bytes.Equal(link.Raw, certificate.Raw) {
			encodings = append(encodings, link.Raw)
		}
	}
	slices.SortFunc(encodings, bytes.Compare)
	certificates := bytes.Join(encodings, nil)

	sha256Algorithm := algorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}
	inner, err := asn1.Marshal(signedData{
		Version:          1,
		DigestAlgorithms: []algorithmIdentifier{sha256Algorithm},
		ContentInfo:      contentInfo{ContentType: oidData},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certificates},
		SignerInfos: []signerInfo{{
			Version:             1,
			IssuerAndSerial:     issuerAndSerial{Issuer: asn1.RawValue{FullBytes: certificate.RawIssuer}, Serial: certificate.SerialNumber},
			DigestAlgorithm:     sha256Algorithm,
			EncryptionAlgorithm: algorithmIdentifier{Algorithm: oidRSA, Parameters: asn1.NullRawValue},
			EncryptedDigest:     signature,
		}},
	})
	if err != nil {
		return nil, fmt.Errorf("encode rdp signature: %w", err)
	}
	der, err := asn1.Marshal(signedDataEnvelope{
		ContentType: oidSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner},
	})
	if err != nil {
		return nil, fmt.Errorf("encode rdp signature: %w", err)
	}
	return der, nil
}

// signatureLine puts the signature behind the header rdpsign.exe writes
// (two fixed words and the length) and into the line format of a profile.
func signatureLine(der []byte) string {
	blob := make([]byte, 12, 12+len(der))
	binary.LittleEndian.PutUint32(blob[0:], 0x00010001)
	binary.LittleEndian.PutUint32(blob[4:], 1)
	binary.LittleEndian.PutUint32(blob[8:], uint32(len(der)))
	blob = append(blob, der...)

	text := base64.StdEncoding.EncodeToString(blob)
	var line strings.Builder
	line.WriteString(signaturePrefix)
	for len(text) > 0 {
		n := min(signatureGroup, len(text))
		line.WriteString(text[:n])
		line.WriteString("  ")
		text = text[n:]
	}
	return line.String()
}
