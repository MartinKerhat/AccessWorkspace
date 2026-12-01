package launcher

import (
	"testing"

	"github.com/MartinKerhat/AccessWorkspace/launcher/internal/payload"
)

func TestValidHostName(t *testing.T) {
	valid := []string{
		"server.example.com", "10.0.0.5", "srv_01", "::1", "[fe80::1]", "jump-host",
		"příklad.example", "deploy@build.example",
	}
	for _, host := range valid {
		if !validHostName(host) {
			t.Errorf("validHostName(%q) = false, want true", host)
		}
	}
	invalid := []string{
		"", "x & calc", "host;reboot", "-oProxyCommand=calc", "host\r\nredirectdrives:i:1",
		`host"`, "host|more", "host>out", "host name", "%COMSPEC%", "host^", "a/b", "host'",
	}
	for _, host := range invalid {
		if validHostName(host) {
			t.Errorf("validHostName(%q) = true, want false", host)
		}
	}
}

func TestValidPort(t *testing.T) {
	for _, port := range []string{"22", "3389", "1", "65535"} {
		if !validPort(port) {
			t.Errorf("validPort(%q) = false, want true", port)
		}
	}
	for _, port := range []string{"", "0", "65536", "22 & calc", "-1", "22\n", "3389:1", "+22", "٢٢"} {
		if validPort(port) {
			t.Errorf("validPort(%q) = true, want false", port)
		}
	}
}

func TestValidThumbprint(t *testing.T) {
	sha1 := "0123456789ABCDEF0123456789abcdef01234567"
	if !validThumbprint(sha1) || !validThumbprint(sha1+"0123456789ABCDEF01234567") {
		t.Error("real thumbprints refused")
	}
	for _, value := range []string{"", "ABC", sha1 + "'; calc; '", sha1[:39] + "'", sha1 + "0"} {
		if validThumbprint(value) {
			t.Errorf("validThumbprint(%q) = true, want false", value)
		}
	}
}

func TestValidateLaunchFields(t *testing.T) {
	launch := func(resourceType string, target string, metadata map[string]interface{}) payload.LaunchPayload {
		return payload.LaunchPayload{ResourceType: resourceType, Target: target, Metadata: metadata}
	}

	accepted := []payload.LaunchPayload{
		launch("rdp", "server.example.com", map[string]interface{}{
			"port": "3389", "username": "John Smith", "connectionDomain": "CORP",
			"connectionGatewayHost":      "gateway.example.com",
			"rdpSigningThumbprintSha256": "0123456789ABCDEF0123456789ABCDEF01234567",
		}),
		launch("rdp", "10.1.2.3", map[string]interface{}{"username": `CORP\john`}),
		launch("rdp", "host", map[string]interface{}{"username": "john@corp.example"}),
		launch("ssh", "host", map[string]interface{}{}),
		launch("ssh", "", map[string]interface{}{}), // a missing host is reported by the SSH flow itself
	}
	for _, item := range accepted {
		if err := validateLaunchFields(item); err != nil {
			t.Errorf("validateLaunchFields(%+v) = %v, want nil", item, err)
		}
	}

	refused := []payload.LaunchPayload{
		launch("ssh", "x & calc", map[string]interface{}{}),
		launch("ssh", "host", map[string]interface{}{"port": "22 & calc"}),
		launch("ssh", "host", map[string]interface{}{"username": "-oProxyCommand=calc"}),
		launch("rdp", "host", map[string]interface{}{"username": "john\r\nredirectdrives:i:1"}),
		launch("rdp", "host", map[string]interface{}{"connectionDomain": "CORP\ndrivestoredirect:s:*"}),
		launch("rdp", "host", map[string]interface{}{"connectionGatewayHost": "gw\r\nfull address:s:evil"}),
		launch("rdp", "host", map[string]interface{}{"rdpSigningThumbprintSha256": "AB'; Start-Process calc; '"}),
	}
	for _, item := range refused {
		if err := validateLaunchFields(item); err == nil {
			t.Errorf("validateLaunchFields(%+v) = nil, want an error", item)
		}
	}
}

func TestConsoleSafeAccountName(t *testing.T) {
	for _, name := range []string{"", "root", "deploy_user", `CORP\john`, "john@corp.example", "svc-backup$", "jörg"} {
		if !consoleSafeAccountName(name) {
			t.Errorf("consoleSafeAccountName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"x & calc", "a|b", "a>b", "a<b", "a^b", "%USERNAME%", `a"b`, "a b", "a!b", "(a)", "-l"} {
		if consoleSafeAccountName(name) {
			t.Errorf("consoleSafeAccountName(%q) = true, want false", name)
		}
	}
}

// Only refusals are exercised: an accepted address would open the browser.
func TestOpenURLRefusesEverythingButWebAddresses(t *testing.T) {
	for _, target := range []string{
		`C:\Windows\System32\calc.exe`,
		"file:///etc/passwd",
		`\\attacker.example\share\run.exe`,
		"ms-msdt:/id PCWDiagnostic",
		"javascript:alert(1)",
		"-a Calculator",
		"https://",
	} {
		if err := openURL(target); err == nil {
			t.Errorf("openURL(%q) was accepted", target)
		}
	}
}
