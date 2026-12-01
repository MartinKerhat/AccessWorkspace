package api

import (
	"net/http/httptest"
	"testing"
)

func TestLauncherDownloadNameCarriesTheWorkspaceAddress(t *testing.T) {
	const asset = "access-workspace-launcher-windows-amd64-v0.7.5.exe"
	cases := map[string]string{
		"workspace.example.com":      "access-workspace-launcher-windows-amd64-v0.7.5@workspace.example.com.exe",
		"Workspace.Example.com":      "access-workspace-launcher-windows-amd64-v0.7.5@workspace.example.com.exe",
		"workspace.example.com:8443": "access-workspace-launcher-windows-amd64-v0.7.5@workspace.example.com_8443.exe",
		"localhost:8080":             "access-workspace-launcher-windows-amd64-v0.7.5@localhost_8080.exe",
		"10.0.0.5":                   "access-workspace-launcher-windows-amd64-v0.7.5@10.0.0.5.exe",
		// Anything that is not a plain host name leaves the name alone.
		"":                      asset,
		"[::1]:8080":            asset,
		`evil.example" x=".exe`: asset,
		"a b.example":           asset,
		"..\\..\\evil":          asset,
		"host/path":             asset,
		"host:notaport":         asset,
		"-leading.example":      asset,
	}
	for host, want := range cases {
		if got := launcherDownloadName(asset, host); got != want {
			t.Errorf("launcherDownloadName(%q) = %q, want %q", host, got, want)
		}
	}

	if got := launcherDownloadName("launcher.tar.gz", "workspace.example.com"); got != "launcher.tar.gz" {
		t.Errorf("a non-exe download was renamed to %q", got)
	}
}

func TestRequestedHostPrefersTheForwardedHost(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/artifacts/download/launcher-windows/x.exe", nil)
	r.Host = "backend:8080"
	if got := requestedHost(r); got != "backend:8080" {
		t.Errorf("requestedHost without a proxy header = %q", got)
	}
	r.Header.Set("X-Forwarded-Host", "workspace.example.com, inner.example")
	if got := requestedHost(r); got != "workspace.example.com" {
		t.Errorf("requestedHost behind a proxy = %q", got)
	}
}
