package resources

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/artifacts"
)

// serverSignedRDPLauncherVersion is the first launcher that takes a signature
// made by the server. Older launchers sign the profile themselves and need
// the signing key for it.
const serverSignedRDPLauncherVersion = "0.7.7"

// rdpConnectionLines are the lines of a Windows launcher's .rdp profile that
// a signature covers: where the session goes and how it authenticates. The
// launcher builds the same lines from the same payload (rdpConnectionLines in
// launcher/internal/launcher/launcher.go) and uses the server's signature only
// when the two agree, so a change here needs the same change there.
func rdpConnectionLines(host string, port string, gateway string) []string {
	lines := []string{
		fmt.Sprintf("full address:s:%s:%s", host, port),
		"prompt for credentials:i:0",
		"promptcredentialonce:i:1",
		"negotiate security layer:i:1",
		"enablecredsspsupport:i:1",
		"authentication level:i:0",
	}
	if gateway != "" {
		lines = append(lines,
			fmt.Sprintf("gatewayhostname:s:%s", gateway),
			"gatewayusagemethod:i:1",
			"gatewaycredentialssource:i:0",
			"gatewayprofileusagemethod:i:1",
		)
	}
	return lines
}

func launchMetadataText(metadata map[string]any, key string) string {
	text, _ := metadata[key].(string)
	return strings.TrimSpace(text)
}

// addRDPSigning completes an RDP launch payload with what the launcher that
// redeems the ticket needs to open a signed profile.
//
// A launcher from serverSignedRDPLauncherVersion on gets the signature and
// never the key. An older one gets the key, as before, but only for a
// certificate that launchers already hold; once the workspace has a
// certificate whose key stayed on the server, an older launcher gets nothing
// and opens an unsigned profile.
//
// Signing is not allowed to stop a launch: when it fails the payload goes out
// without it and Windows shows its unknown-publisher warning.
func (s *Service) addRDPSigning(ctx context.Context, payload LaunchPayload, launcherVersion string) LaunchPayload {
	if payload.ResourceType != TypeRDP || s.rdpSigning == nil {
		return payload
	}
	config, err := s.rdpSigning.GetRDPSigningRuntime(ctx)
	if err != nil {
		log.Printf("rdp signing: read configuration: %v", err)
		return payload
	}
	if !config.Enabled || !config.CertificateConfigured {
		return payload
	}
	payload.Metadata = cloneLaunchMetadata(payload.Metadata)

	launcherVersion = strings.TrimSpace(launcherVersion)
	if launcherVersion == "" || artifacts.CompareVersions(launcherVersion, serverSignedRDPLauncherVersion) < 0 {
		if config.KeyStaysOnServer {
			return payload
		}
		payload.Metadata["rdpSigningEnabled"] = true
		payload.Metadata["rdpSigningSubject"] = config.Subject
		payload.Metadata["rdpSigningThumbprintSha256"] = config.ThumbprintSHA256
		payload.Metadata["rdpSigningPfxBase64"] = config.PFXBase64
		payload.Metadata["rdpSigningPfxPassword"] = config.PFXPassword
		payload.Metadata["rdpSigningLeafCertBase64"] = config.LeafCertBase64
		payload.Metadata["rdpSigningRootCertBase64"] = config.RootCertBase64
		return payload
	}

	port := launchMetadataText(payload.Metadata, "port")
	if port == "" {
		port = "3389"
	}
	lines := rdpConnectionLines(
		strings.TrimSpace(payload.Target),
		port,
		launchMetadataText(payload.Metadata, "connectionGatewayHost"),
	)
	signature, err := s.rdpSigning.SignRDPProfile(ctx, lines)
	if err != nil {
		log.Printf("rdp signing: sign profile for resource %s: %v", payload.ResourceID, err)
		return payload
	}
	payload.Metadata["rdpSigningEnabled"] = true
	payload.Metadata["rdpSigningSubject"] = signature.Subject
	payload.Metadata["rdpSigningThumbprintSha256"] = signature.Thumbprint
	payload.Metadata["rdpSignedLines"] = lines
	payload.Metadata["rdpSignatureLines"] = signature.Lines
	return payload
}
