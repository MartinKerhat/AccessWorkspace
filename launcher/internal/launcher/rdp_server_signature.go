package launcher

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/MartinKerhat/AccessWorkspace/launcher/internal/payload"
)

// A workspace that signs RDP profiles itself sends, with the launch, the
// connection lines it signed ("rdpSignedLines") and the lines that complete a
// signed profile ("rdpSignatureLines"). The signing key stays on the server;
// what is in this file replaces rdpsign.exe and the key it needed.

var (
	rdpSignScopeLine = regexp.MustCompile(`^signscope:s:[A-Za-z][A-Za-z ,-]*$`)
	rdpSignatureLine = regexp.MustCompile(`^signature:s:[A-Za-z0-9+/= ]+$`)
)

// serverRDPSignature returns the lines that turn the profile into one signed
// by the workspace: the alternate address, the signscope and the signature.
// It returns nil when the workspace sent no signature, and an error when it
// sent one that cannot be used.
//
// The signature is taken only for exactly the connection lines this launcher
// writes on its own. Moving the signing to the server therefore gives the
// server no say over the profile it did not have before: it cannot add a
// setting (a redirected drive, a program to start), it can only vouch for the
// lines the launcher would have written anyway.
func serverRDPSignature(metadata map[string]interface{}, connectionLines []string) ([]string, error) {
	_, sentSigned := metadata["rdpSignedLines"]
	_, sentSignature := metadata["rdpSignatureLines"]
	if !sentSigned && !sentSignature {
		return nil, nil
	}
	if signed := payload.MetadataStrings(metadata, "rdpSignedLines"); !slices.Equal(signed, connectionLines) {
		return nil, errors.New("the workspace signed other connection settings than this launcher writes")
	}
	appended := payload.MetadataStrings(metadata, "rdpSignatureLines")
	if len(appended) != 3 ||
		appended[0] != "alternate "+connectionLines[0] ||
		!rdpSignScopeLine.MatchString(appended[1]) ||
		!rdpSignatureLine.MatchString(appended[2]) {
		return nil, errors.New("the workspace's signature lines are not an alternate address, a signscope and a signature")
	}
	return appended, nil
}

// encodeSignedRDPProfile lays a signed profile out the way rdpsign.exe leaves
// it on disk: UTF-16LE behind a byte order mark, every line closed by CR CR LF.
// Files in that layout are what mstsc has been opening all along.
func encodeSignedRDPProfile(lines []string) []byte {
	var text strings.Builder
	for _, line := range lines {
		text.WriteString(line)
		text.WriteString("\r\r\n")
	}
	units := utf16.Encode([]rune(text.String()))
	encoded := make([]byte, 0, 2+len(units)*2)
	encoded = append(encoded, 0xFF, 0xFE)
	for _, unit := range units {
		encoded = append(encoded, byte(unit), byte(unit>>8))
	}
	return encoded
}

// writeServerSignedRDPProfile stores the profile with the workspace's
// signature. The same connection gives the same bytes every time (the
// signature has no timestamp), so the file is rewritten only when something
// about the connection or the certificate changed.
func writeServerSignedRDPProfile(item payload.LaunchPayload, lines []string) (string, error) {
	profilePath, err := rdpProfilePath(item)
	if err != nil {
		return "", err
	}
	content := encodeSignedRDPProfile(lines)
	if existing, err := os.ReadFile(profilePath); err == nil && bytes.Equal(existing, content) {
		return profilePath, nil
	}
	tempPath := profilePath + ".tmp"
	if err := os.WriteFile(tempPath, content, 0o600); err != nil {
		return "", fmt.Errorf("write rdp profile: %w", err)
	}
	if err := os.Rename(tempPath, profilePath); err != nil {
		return "", fmt.Errorf("replace rdp profile: %w", err)
	}
	// The marker records which certificate this launcher signed the file
	// with. It did not sign this one.
	_ = os.Remove(rdpProfileSignerThumbprintPath(profilePath))
	return profilePath, nil
}

// managedRDPPublisherSubject is how Windows shows the subject of the signing
// certificate a workspace makes for itself.
const managedRDPPublisherSubject = "CN=Access Workspace Test RDP Publisher, O=Access Workspace"

// rdpSigningPackagePath is where earlier launchers kept the signing package a
// workspace handed them before importing it.
func rdpSigningPackagePath() (string, error) {
	baseDir, err := launcherDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(baseDir, "certificates", "rdp-signing-test.pfx"), nil
}

// removeHandedOutRDPSigningKey takes the signing key off this machine once
// the workspace signs profiles itself: the certificate with its private key
// from the user's store, and the package file it was imported from. The file
// is the trace that there is something to remove, so this costs nothing on a
// machine that never held a key, and on the others it runs until it worked.
//
// The machine's trust in the publisher (its certificate without a key, and
// the thumbprint in the Remote Desktop policy) is a different thing and stays.
func removeHandedOutRDPSigningKey() {
	packagePath, err := rdpSigningPackagePath()
	if err != nil {
		return
	}
	if _, err := os.Stat(packagePath); err != nil {
		return
	}
	command := exec.Command(
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-ExecutionPolicy", "Bypass",
		"-Command",
		removeCertificatesWithKeyScript(managedRDPPublisherSubject),
	)
	hideWindow(command)
	if output, err := command.CombinedOutput(); err != nil {
		Logf("rdp: removing the signing key from this user's certificate store failed (will try again): %v (%s)", err, strings.TrimSpace(string(output)))
		return
	}
	if err := os.Remove(packagePath); err != nil {
		Logf("rdp: removing the signing package file failed (will try again): %v", err)
		return
	}
	Logf("rdp: the workspace signs profiles itself; removed the signing key from this user's certificate store")
}

// removeCertificatesWithKeyScript is the PowerShell that deletes, from the
// current user's personal store, every certificate with the given subject
// together with its private key. The subject goes into a quoted string, so
// one that could end the string is refused.
func removeCertificatesWithKeyScript(subject string) string {
	if strings.ContainsAny(subject, "'`$\"\r\n") {
		return "exit 1"
	}
	// Remove-Item takes -DeleteKey only when it is given the path: the
	// parameter belongs to the certificate store, which a piped item does not
	// name (seen with Windows PowerShell 5.1).
	return "$ErrorActionPreference = 'Stop'; " +
		"Get-ChildItem Cert:\\CurrentUser\\My | " +
		"Where-Object { $_.Subject -eq '" + subject + "' } | " +
		"ForEach-Object { Remove-Item -Path ('Cert:\\CurrentUser\\My\\' + $_.Thumbprint) -DeleteKey }"
}
