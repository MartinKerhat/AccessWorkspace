//go:build windows

package launcher

import (
	"fmt"
	"os/exec"
	"time"

	"github.com/MartinKerhat/AccessWorkspace/launcher/internal/payload"
)

// runRDPPlatform is the Windows RDP flow: temporary Credential Manager
// handoff (wincred_windows.go), a stable signed .rdp profile, and mstsc.
func runRDPPlatform(item payload.LaunchPayload, host string, port string, gatewayHost string) error {
	args := buildRDPArgs(host, port, item.Metadata)

	login := windowsConnectionIdentity(
		payload.MetadataString(item.Metadata, "connectionDomain"),
		payload.MetadataString(item.Metadata, "username"),
	)
	secret := payload.MetadataSecret(item.Metadata, "secretValue")
	stored := []storedCredential{}
	// Until mstsc runs, nothing else would remove the entries again.
	handedOver := false
	defer func() {
		if !handedOver {
			clearWindowsCredentials(stored)
		}
	}()
	if login != "" && secret != "" {
		for _, target := range buildRDPStoredCredentialTargets(host, port) {
			if err := writeWindowsCredential(credTypeGeneric, target, login, secret); err != nil {
				return fmt.Errorf("store rdp credentials: %w", err)
			}
			stored = append(stored, storedCredential{Target: target, Type: credTypeGeneric})
		}
		if gatewayHost != "" {
			// The RD Gateway is a second authenticated hop and its credential
			// lookup does NOT use the generic TERMSRV/* entries that satisfy the
			// target hop — it reads a DOMAIN-type credential for the bare gateway
			// hostname (exactly what Windows stores when "remember me" is ticked
			// on the gateway prompt). A generic entry does not work here
			// (verified: mstsc still prompted).
			if err := writeWindowsCredential(credTypeDomainPassword, gatewayHost, login, secret); err != nil {
				return fmt.Errorf("store rdp gateway credentials: %w", err)
			}
			stored = append(stored, storedCredential{Target: gatewayHost, Type: credTypeDomainPassword})
		}
		Logf("rdp: stored credentials for %d targets", len(stored))
	} else {
		Logf("rdp: no stored credentials (login present=%t, secret present=%t)", login != "", secret != "")
	}

	tempFile := ""
	if login != "" {
		// A workspace that signs profiles itself sends the signature; an
		// older one sends its signing key and the profile is signed here.
		signature, signatureErr := serverRDPSignature(item.Metadata, rdpConnectionLines(host, port, gatewayHost))
		if signatureErr != nil {
			// The profile is then written without a signature and mstsc
			// asks about the unknown publisher: better than no connection.
			Logf("rdp: the workspace's signature is not used: %v", signatureErr)
		}
		var err error
		signRequired := false
		if signature != nil {
			lines := buildRDPProfileLines(host, port, item.Metadata,
				payload.MetadataString(item.Metadata, "username"),
				payload.MetadataString(item.Metadata, "connectionDomain"))
			tempFile, err = writeServerSignedRDPProfile(item, append(lines, signature...))
			if err != nil {
				return err
			}
			Logf("rdp: profile %s (signed by the workspace)", tempFile)
			removeHandedOutRDPSigningKey()
		} else {
			tempFile, signRequired, err = writeRDPProfile(item, host, port, item.Metadata)
			if err != nil {
				return err
			}
			signRequired = signRequired && signatureErr == nil
			Logf("rdp: profile %s (signRequired=%t, signingEnabled=%t)", tempFile, signRequired, payload.MetadataBool(item.Metadata, "rdpSigningEnabled"))
			if signatureErr == nil {
				if err := ensureRDPSigningTrust(item.Metadata); err != nil {
					return err
				}
			}
		}
		if payload.MetadataBool(item.Metadata, "rdpSigningEnabled") {
			// Best-effort: ensure this machine trusts the deployment's RDP
			// publisher before mstsc opens the signed profile. Idempotent — it
			// skips (no prompt) when the thumbprint is already trusted, so it
			// only elevates the first time or when the cert rotates. If it fails
			// (e.g. elevation declined) the launch still proceeds; mstsc just
			// shows its untrusted-publisher warning.
			if err := SyncAgentPrerequisites(); err != nil {
				Logf("rdp: publisher trust sync failed (continuing): %v", err)
			}
		}
		if signRequired {
			if err := signRDPProfile(item.Metadata, tempFile); err != nil {
				return err
			}
			Logf("rdp: profile signed")
		}
		args = []string{tempFile}
	}

	command := exec.Command("mstsc.exe", args...)
	if err := command.Start(); err != nil {
		return fmt.Errorf("start mstsc: %w", err)
	}
	Logf("rdp: mstsc started (pid=%d, args=%v)", command.Process.Pid, args)
	go focusLaunchedWindow(command.Process.Pid)
	handedOver = true
	clearRDPCredentialsWhenDone(stored, command.Process.Pid)
	// mstsc exiting within the watch window means no connection window ever
	// appeared (rejected signature, corrupt profile, ...). Without this check
	// the web app reports a successful hand-off while nothing happens.
	if err := waitForEarlyRDPExit(command, 2500*time.Millisecond); err != nil {
		return err
	}
	return nil
}
