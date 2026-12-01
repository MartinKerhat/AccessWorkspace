package launcher

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/MartinKerhat/AccessWorkspace/launcher/internal/payload"
)

// Launch fields end up in command lines, .rdp profiles and PowerShell snippets.
// They come from the workspace, where anyone allowed to edit a shared
// connection can type them, so they are checked here before any of that
// happens. The checks only refuse what no real host or account name contains.

var thumbprintPattern = regexp.MustCompile(`^[0-9A-Fa-f]{40}$|^[0-9A-Fa-f]{64}$`)

// validThumbprint reports whether value is a certificate thumbprint: 40
// (SHA-1) or 64 (SHA-256) hex digits and nothing else.
func validThumbprint(value string) bool {
	return thumbprintPattern.MatchString(value)
}

func containsControlCharacter(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// validHostName accepts DNS names, IPv4 and IPv6 literals, and the user@host
// form some stored SSH targets use. Letters and digits of any script are
// allowed; whitespace, quotes and shell metacharacters are not.
func validHostName(value string) bool {
	if value == "" || strings.HasPrefix(value, "-") {
		return false
	}
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		if !strings.ContainsRune(".-_:[]@", r) {
			return false
		}
	}
	return true
}

func validPort(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	number, err := strconv.Atoi(value)
	return err == nil && number >= 1 && number <= 65535
}

// validAccountName covers user and domain names: free text (Windows accounts
// may contain spaces), but no line breaks or other control characters, which
// would add lines to an .rdp profile, and no leading dash, which a command
// line would read as an option.
func validAccountName(value string) bool {
	return !strings.HasPrefix(value, "-") && !containsControlCharacter(value)
}

// validateLaunchFields refuses a resolved SSH or RDP payload whose fields
// could not be a real connection.
func validateLaunchFields(item payload.LaunchPayload) error {
	if item.ResourceType != "ssh" && item.ResourceType != "rdp" {
		return nil
	}
	if host := strings.TrimSpace(item.Target); host != "" && !validHostName(host) {
		return fmt.Errorf("the connection's host %q is not a valid host name or address — correct it in the workspace", host)
	}
	if port := payload.MetadataString(item.Metadata, "port"); port != "" && !validPort(port) {
		return fmt.Errorf("the connection's port %q is not a number between 1 and 65535 — correct it in the workspace", port)
	}
	if gateway := payload.MetadataString(item.Metadata, "connectionGatewayHost"); gateway != "" && !validHostName(gateway) {
		return fmt.Errorf("the connection's gateway %q is not a valid host name or address — correct it in the workspace", gateway)
	}
	if username := payload.MetadataString(item.Metadata, "username"); !validAccountName(username) {
		return fmt.Errorf("the connection's user name %q starts with a dash or contains a line break — correct it in the workspace", username)
	}
	if domain := payload.MetadataString(item.Metadata, "connectionDomain"); !validAccountName(domain) {
		return fmt.Errorf("the connection's domain %q starts with a dash or contains a line break — correct it in the workspace", domain)
	}
	if thumbprint := payload.MetadataString(item.Metadata, "rdpSigningThumbprintSha256"); thumbprint != "" && !validThumbprint(thumbprint) {
		return fmt.Errorf("the workspace sent an RDP signing thumbprint that is not a certificate thumbprint")
	}
	return nil
}

// consoleSafeAccountName reports whether a user name can be placed on a
// cmd.exe command line as it is. Only the Windows native-ssh hand-off needs
// it: that one runs inside `cmd.exe /k`, where characters such as & | < > ^ %
// and quotes are commands to the console, not text.
func consoleSafeAccountName(value string) bool {
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		if !strings.ContainsRune(`._-@\$+~#=`, r) {
			return false
		}
	}
	return !strings.HasPrefix(value, "-")
}
