package resources

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/auth"
)

// fakeRDPSigning stands in for the workspace's signing settings. It records
// the lines it was asked to sign.
type fakeRDPSigning struct {
	config  RDPSigningRuntimeConfig
	signErr error
	signed  [][]string
}

func (f *fakeRDPSigning) GetRDPSigningRuntime(context.Context) (RDPSigningRuntimeConfig, error) {
	return f.config, nil
}

func (f *fakeRDPSigning) SignRDPProfile(_ context.Context, lines []string) (RDPProfileSignature, error) {
	if f.signErr != nil {
		return RDPProfileSignature{}, f.signErr
	}
	f.signed = append(f.signed, slices.Clone(lines))
	return RDPProfileSignature{
		Lines:      []string{"alternate " + lines[0], "signscope:s:Full Address", "signature:s:AAAA  "},
		Subject:    f.config.Subject,
		Thumbprint: f.config.ThumbprintSHA256,
	}, nil
}

func rdpSigningConfig(keyStaysOnServer bool) RDPSigningRuntimeConfig {
	return RDPSigningRuntimeConfig{
		Enabled:               true,
		CertificateConfigured: true,
		Subject:               "CN=Access Workspace Test RDP Publisher,O=Access Workspace",
		ThumbprintSHA256:      "0123456789ABCDEF0123456789ABCDEF01234567",
		PFXBase64:             "cGFja2FnZQ==",
		PFXPassword:           "package-password",
		LeafCertBase64:        "bGVhZg==",
		RootCertBase64:        "cm9vdA==",
		KeyStaysOnServer:      keyStaysOnServer,
	}
}

// resolveRDPLaunch launches an RDP connection and redeems its ticket the way
// a launcher of the given version would.
func resolveRDPLaunch(t *testing.T, signing *fakeRDPSigning, gateway string, launcherVersion string) LaunchPayload {
	t.Helper()
	port := 3390
	store := &launchTestStore{resource: Resource{
		ID:                    "conn-rdp",
		Name:                  "Coketown console",
		Type:                  TypeRDP,
		Category:              "connections",
		TargetHost:            "console.coketown.invalid",
		TargetPort:            &port,
		LaunchAllowed:         true,
		Username:              "operator",
		ConnectionGatewayHost: gateway,
		Secret:                Secret{Mode: SecretModePrompt},
	}}
	service := NewService(store, &captureAuditLogger{}, fakeKeyVaultResolver{}, nil, nil, signing)
	user := auth.User{ID: "alice", IsAdmin: true, Rights: []string{"connections.launch"}}

	issued, err := service.Launch(context.Background(), user, "conn-rdp")
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	for key := range issued.Metadata {
		if isRDPSigningField(key) {
			t.Fatalf("the browser's part of the launch carries %q", key)
		}
	}
	ticket, _ := issued.Metadata["launcherTicket"].(string)
	resolved, err := service.ResolveLaunchTicket(context.Background(), ticket, launcherVersion)
	if err != nil {
		t.Fatalf("resolve ticket: %v", err)
	}
	return resolved
}

// isRDPSigningField tells whether a payload field belongs to profile signing.
func isRDPSigningField(key string) bool {
	return strings.HasPrefix(key, "rdpSigning") || key == "rdpSignedLines" || key == "rdpSignatureLines"
}

var rdpSigningKeyFields = []string{"rdpSigningPfxBase64", "rdpSigningPfxPassword", "rdpSigningLeafCertBase64", "rdpSigningRootCertBase64"}

func TestCurrentLauncherGetsASignatureAndNeverTheKey(t *testing.T) {
	for _, keyStaysOnServer := range []bool{false, true} {
		signing := &fakeRDPSigning{config: rdpSigningConfig(keyStaysOnServer)}
		resolved := resolveRDPLaunch(t, signing, "", "0.7.7")

		for _, field := range rdpSigningKeyFields {
			if _, present := resolved.Metadata[field]; present {
				t.Errorf("keyStaysOnServer=%t: payload carries %s", keyStaysOnServer, field)
			}
		}
		want := []string{
			"full address:s:console.coketown.invalid:3390",
			"prompt for credentials:i:0",
			"promptcredentialonce:i:1",
			"negotiate security layer:i:1",
			"enablecredsspsupport:i:1",
			"authentication level:i:0",
		}
		got, _ := resolved.Metadata["rdpSignedLines"].([]string)
		if !slices.Equal(got, want) {
			t.Errorf("signed lines:\n got %q\nwant %q", got, want)
		}
		if len(signing.signed) != 1 || !slices.Equal(signing.signed[0], want) {
			t.Errorf("signer was given %q", signing.signed)
		}
		appended, _ := resolved.Metadata["rdpSignatureLines"].([]string)
		if len(appended) != 3 || appended[0] != "alternate full address:s:console.coketown.invalid:3390" {
			t.Errorf("signature lines: %q", appended)
		}
		if resolved.Metadata["rdpSigningEnabled"] != true || metadataString(resolved.Metadata, "rdpSigningThumbprintSha256") != signing.config.ThumbprintSHA256 {
			t.Errorf("payload does not name the signing certificate: %#v", resolved.Metadata)
		}
	}
}

func TestSignedLinesOfAGatewayConnection(t *testing.T) {
	signing := &fakeRDPSigning{config: rdpSigningConfig(true)}
	resolved := resolveRDPLaunch(t, signing, " gateway.coketown.invalid ", "0.8.0")

	want := []string{
		"full address:s:console.coketown.invalid:3390",
		"prompt for credentials:i:0",
		"promptcredentialonce:i:1",
		"negotiate security layer:i:1",
		"enablecredsspsupport:i:1",
		"authentication level:i:0",
		"gatewayhostname:s:gateway.coketown.invalid",
		"gatewayusagemethod:i:1",
		"gatewaycredentialssource:i:0",
		"gatewayprofileusagemethod:i:1",
	}
	if got, _ := resolved.Metadata["rdpSignedLines"].([]string); !slices.Equal(got, want) {
		t.Errorf("signed lines:\n got %q\nwant %q", got, want)
	}
}

func TestOlderLauncherGetsTheKeyOnlyOfACertificateItAlreadyHolds(t *testing.T) {
	for _, version := range []string{"0.7.6", ""} {
		signing := &fakeRDPSigning{config: rdpSigningConfig(false)}
		resolved := resolveRDPLaunch(t, signing, "", version)
		for _, field := range rdpSigningKeyFields {
			if metadataString(resolved.Metadata, field) == "" {
				t.Errorf("launcher %q, certificate from before: payload lacks %s", version, field)
			}
		}
		if _, present := resolved.Metadata["rdpSignedLines"]; present || len(signing.signed) != 0 {
			t.Errorf("launcher %q was sent a server signature it cannot use", version)
		}

		signing = &fakeRDPSigning{config: rdpSigningConfig(true)}
		resolved = resolveRDPLaunch(t, signing, "", version)
		for key := range resolved.Metadata {
			if isRDPSigningField(key) {
				t.Errorf("launcher %q, key stays on the server: payload carries %q", version, key)
			}
		}
	}
}

func TestLaunchGoesOnWhenSigningIsOffOrFails(t *testing.T) {
	off := rdpSigningConfig(true)
	off.Enabled = false
	cases := map[string]*fakeRDPSigning{
		"signing off":   {config: off},
		"signing fails": {config: rdpSigningConfig(true), signErr: errors.New("package unreadable")},
	}
	for name, signing := range cases {
		resolved := resolveRDPLaunch(t, signing, "", "0.7.7")
		if resolved.Method != "launcher_handoff" || resolved.Target != "console.coketown.invalid" {
			t.Errorf("%s: the launch did not come through: %#v", name, resolved)
		}
		for key := range resolved.Metadata {
			if isRDPSigningField(key) {
				t.Errorf("%s: payload carries %q", name, key)
			}
		}
	}
}
