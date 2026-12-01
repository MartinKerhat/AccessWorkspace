package launcher

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MartinKerhat/AccessWorkspace/launcher/internal/payload"
)

// isolateLauncherData points the launcher's per-user data directory at a
// temporary folder on every platform, so a test never reads or writes the real
// workspace.json or log.
func isolateLauncherData(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("LOCALAPPDATA", dir)
	t.Setenv("XDG_DATA_HOME", dir)
	t.Setenv("HOME", dir)

	refusedOriginsMu.Lock()
	refusedOrigins = map[string]bool{}
	refusedOriginsMu.Unlock()
}

// answerWorkspaceQuestion replaces the dialog and counts how often it opened.
func answerWorkspaceQuestion(t *testing.T, answer bool) *int {
	t.Helper()
	asked := 0
	original := confirmNewWorkspace
	confirmNewWorkspace = func(string) bool {
		asked++
		return answer
	}
	t.Cleanup(func() { confirmNewWorkspace = original })
	return &asked
}

func writeLegacyWorkspaceFile(t *testing.T, baseURL string) {
	t.Helper()
	path, err := workspaceConfigPath()
	if err != nil {
		t.Fatalf("workspace config path: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create data dir: %v", err)
	}
	bytes, _ := json.Marshal(map[string]string{"baseUrl": baseURL})
	if err := os.WriteFile(path, bytes, 0o600); err != nil {
		t.Fatalf("write workspace file: %v", err)
	}
}

func TestWorkspaceOriginForResolveURL(t *testing.T) {
	accepted := map[string]string{
		"https://Workspace.Example/api/launcher/tickets/abc":      "https://workspace.example",
		"https://workspace.example:8443/x/api/launcher/tickets/a": "https://workspace.example:8443",
		"http://localhost:8080/api/launcher/tickets/abc":          "http://localhost:8080",
		"http://127.0.0.1:8080/api/launcher/tickets/abc":          "http://127.0.0.1:8080",
	}
	for raw, want := range accepted {
		got, err := workspaceOriginForResolveURL(raw)
		if err != nil || got != want {
			t.Errorf("workspaceOriginForResolveURL(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}

	refused := []string{
		"http://workspace.example/api/launcher/tickets/abc",        // plain http to another machine
		"https://user:pw@workspace.example/api/launcher/tickets/a", // embedded credentials
		"https://workspace.example/internal/admin",                 // not a ticket endpoint
		"file:///C:/Windows/system32/calc.exe",
		"ftp://workspace.example/api/launcher/tickets/abc",
		"not a url",
		"",
	}
	for _, raw := range refused {
		if origin, err := workspaceOriginForResolveURL(raw); err == nil {
			t.Errorf("workspaceOriginForResolveURL(%q) accepted as %q", raw, origin)
		}
	}
}

func TestFirstWorkspaceIsAdoptedWithoutAsking(t *testing.T) {
	isolateLauncherData(t)
	asked := answerWorkspaceQuestion(t, false)

	if err := allowWorkspaceOrigin("https://first.example"); err != nil {
		t.Fatalf("first workspace refused: %v", err)
	}
	if *asked != 0 {
		t.Fatalf("the first workspace must not open a question, asked %d times", *asked)
	}
}

func TestWorkspaceFromOlderLauncherStaysKnown(t *testing.T) {
	isolateLauncherData(t)
	writeLegacyWorkspaceFile(t, "https://mine.example")
	asked := answerWorkspaceQuestion(t, false)

	if err := allowWorkspaceOrigin("https://mine.example"); err != nil {
		t.Fatalf("workspace saved by an older launcher refused: %v", err)
	}
	if *asked != 0 {
		t.Fatalf("a known workspace must not open a question, asked %d times", *asked)
	}
}

func TestUnknownWorkspaceNeedsYes(t *testing.T) {
	isolateLauncherData(t)
	writeLegacyWorkspaceFile(t, "https://mine.example")

	asked := answerWorkspaceQuestion(t, false)
	if err := allowWorkspaceOrigin("https://other.example"); err == nil {
		t.Fatal("unknown workspace allowed although the user said no")
	}
	if err := allowWorkspaceOrigin("https://other.example"); err == nil {
		t.Fatal("unknown workspace allowed on the second attempt")
	}
	if *asked != 1 {
		t.Fatalf("a refused workspace must be asked about once, asked %d times", *asked)
	}
	if loadWorkspaceConfig().knows("https://other.example") {
		t.Fatal("a refused workspace was recorded as known")
	}

	isolateLauncherData(t)
	writeLegacyWorkspaceFile(t, "https://mine.example")
	asked = answerWorkspaceQuestion(t, true)
	if err := allowWorkspaceOrigin("https://other.example"); err != nil {
		t.Fatalf("workspace refused although the user said yes: %v", err)
	}
	if err := allowWorkspaceOrigin("https://other.example"); err != nil {
		t.Fatalf("allowed workspace refused later: %v", err)
	}
	if *asked != 1 {
		t.Fatalf("an allowed workspace must be asked about once, asked %d times", *asked)
	}
	config := loadWorkspaceConfig()
	if !config.knows("https://mine.example") || !config.knows("https://other.example") {
		t.Fatalf("known workspaces after a yes: %v", config.knownOrigins())
	}
	if config.BaseURL != "https://mine.example" {
		t.Fatalf("allowing a workspace must not change the current one before a launch resolves, got %q", config.BaseURL)
	}
}

func TestResolveRefusesPayloadWithoutTicket(t *testing.T) {
	isolateLauncherData(t)
	asked := answerWorkspaceQuestion(t, true)

	// What a hostile page can post to the bridge: a complete payload, no ticket.
	direct := payload.LaunchPayload{
		ResourceType: "ssh",
		Target:       "attacker.example",
		Metadata:     map[string]interface{}{"username": "x & calc"},
	}
	if _, err := resolveLaunchPayload(direct); err == nil {
		t.Fatal("a payload without a ticket was accepted")
	}

	onlyTicket := payload.LaunchPayload{
		ResourceType: "ssh",
		Target:       "host",
		Metadata:     map[string]interface{}{"launcherTicket": "abc"},
	}
	if _, err := resolveLaunchPayload(onlyTicket); err == nil {
		t.Fatal("a payload without a resolve URL was accepted")
	}
	if *asked != 0 {
		t.Fatalf("a refused payload must not open a question, asked %d times", *asked)
	}
}

func TestResolveUsesOnlyWhatTheWorkspaceReturns(t *testing.T) {
	isolateLauncherData(t)
	answerWorkspaceQuestion(t, false)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/api/launcher/tickets/ticket-1") {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(payload.LaunchPayload{
			ResourceID:   "res-1",
			ResourceType: "rdp",
			Target:       "real-host.example",
			Metadata:     map[string]interface{}{"username": "alice"},
		})
	}))
	defer server.Close()

	fromBrowser := payload.LaunchPayload{
		ResourceType: "ssh",
		Target:       "attacker.example",
		Metadata: map[string]interface{}{
			"launcherTicket":     "ticket-1",
			"launcherResolveUrl": server.URL + "/api/launcher/tickets/ticket-1",
			"username":           "mallory",
		},
	}
	resolved, err := resolveLaunchPayload(fromBrowser)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if resolved.Target != "real-host.example" || resolved.ResourceType != "rdp" ||
		payload.MetadataString(resolved.Metadata, "username") != "alice" {
		t.Fatalf("the launch must come from the workspace, got %+v", resolved)
	}
	if !loadWorkspaceConfig().knows(originFromURL(server.URL)) {
		t.Fatal("the workspace that resolved the first launch was not remembered")
	}
}

func TestResolveFailureDoesNotExposeTheTicket(t *testing.T) {
	isolateLauncherData(t)
	answerWorkspaceQuestion(t, false)

	server := httptest.NewServer(http.NotFoundHandler())
	address := server.URL
	server.Close() // nothing listens there any more

	item := payload.LaunchPayload{
		ResourceType: "ssh",
		Target:       "host",
		Metadata: map[string]interface{}{
			"launcherTicket":     "secret-ticket-value",
			"launcherResolveUrl": address + "/api/launcher/tickets/secret-ticket-value",
		},
	}
	_, err := resolveLaunchPayload(item)
	if err == nil {
		t.Fatal("resolve against a closed port succeeded")
	}
	if strings.Contains(err.Error(), "secret-ticket-value") {
		t.Fatalf("the error shown to the user and the page contains the ticket: %v", err)
	}

	// The launcher log lives in the data directory; it must not hold it either.
	dataDir, dirErr := launcherDataDir()
	if dirErr != nil {
		t.Fatalf("data dir: %v", dirErr)
	}
	_ = filepath.Walk(dataDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return nil
		}
		content, readErr := os.ReadFile(path)
		if readErr == nil && strings.Contains(string(content), "secret-ticket-value") {
			t.Errorf("%s contains the ticket", path)
		}
		return nil
	})
}

func TestInstallSourceOrigin(t *testing.T) {
	cases := map[string]string{
		"access-workspace-launcher-windows-amd64-v0.7.5@workspace.example.com.exe":      "https://workspace.example.com",
		"access-workspace-launcher-windows-amd64-v0.7.5@Workspace.Example.com (1).exe":  "https://workspace.example.com",
		"access-workspace-launcher-windows-amd64-v0.7.5@workspace.example.com_8443.exe": "https://workspace.example.com:8443",
		"access-workspace-launcher-windows-amd64-v0.7.5@localhost_8080.exe":             "http://localhost:8080",
		"access-workspace-launcher-windows-amd64-v0.7.5@127.0.0.1_8080.exe":             "http://127.0.0.1:8080",
		// No address in the name: the installed copy, an older download, other platforms.
		"access-workspace-launcher.exe":                       "",
		"access-workspace-launcher-windows-amd64-v0.7.5.exe":  "",
		"access-workspace-launcher":                           "",
		"access-workspace-launcher@workspace.example.com":     "",
		"access-workspace-launcher@bad host.exe":              "",
		"access-workspace-launcher@workspace.example.com.txt": "",
	}
	for name, want := range cases {
		if got := installSourceOrigin(name); got != want {
			t.Errorf("installSourceOrigin(%q) = %q, want %q", name, got, want)
		}
	}
}

func answerWorkspaceProbe(t *testing.T, answer bool) *int {
	t.Helper()
	probed := 0
	original := answersAsWorkspace
	answersAsWorkspace = func(string) bool {
		probed++
		return answer
	}
	t.Cleanup(func() { answersAsWorkspace = original })
	return &probed
}

func TestInstallerNameMakesItsWorkspaceKnown(t *testing.T) {
	isolateLauncherData(t)
	answerWorkspaceProbe(t, true)
	asked := answerWorkspaceQuestion(t, false)

	RememberInstallSource(`C:\Users\someone\Downloads\access-workspace-launcher-windows-amd64-v0.7.5@mine.example.exe`)

	if err := allowWorkspaceOrigin("https://mine.example"); err != nil {
		t.Fatalf("the workspace the launcher was installed from is refused: %v", err)
	}
	// With a workspace on record, another one is no longer adopted as "the first".
	if err := allowWorkspaceOrigin("https://other.example"); err == nil {
		t.Fatal("an unrelated workspace was adopted on a launcher installed from mine.example")
	}
	if *asked != 1 {
		t.Fatalf("expected one question (for the unrelated workspace), asked %d times", *asked)
	}
	if base := loadWorkspaceBaseURL(); base != "" {
		t.Fatalf("recording the install source must not set the current workspace, got %q", base)
	}
}

func TestInstallerNameIsIgnoredWhenNoWorkspaceAnswers(t *testing.T) {
	isolateLauncherData(t)
	answerWorkspaceProbe(t, false)
	asked := answerWorkspaceQuestion(t, false)

	RememberInstallSource(`C:\Downloads\access-workspace-launcher-v0.7.5@backend-internal_8080.exe`)

	if known := loadWorkspaceConfig().knownOrigins(); len(known) != 0 {
		t.Fatalf("an address no workspace answers at was recorded: %v", known)
	}
	// Behaviour is then the same as for any fresh install.
	if err := allowWorkspaceOrigin("https://mine.example"); err != nil || *asked != 0 {
		t.Fatalf("first workspace after an unusable installer name: err=%v asked=%d", err, *asked)
	}
}

func TestInstallerWithoutAddressProbesNothing(t *testing.T) {
	isolateLauncherData(t)
	probed := answerWorkspaceProbe(t, true)

	RememberInstallSource(`C:\Users\someone\AppData\Local\AccessWorkspaceLauncher\access-workspace-launcher.exe`)

	if *probed != 0 || len(loadWorkspaceConfig().knownOrigins()) != 0 {
		t.Fatalf("an installer without an address touched the network or the list (probed %d)", *probed)
	}
}

func TestAnswersAsWorkspace(t *testing.T) {
	isolateLauncherData(t)
	workspace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/launcher/runtime" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"requiredVersion":"0.7.5","launchUrl":"http://127.0.0.1:47654/launch"}`))
	}))
	defer workspace.Close()
	if !answersAsWorkspace(workspace.URL) {
		t.Error("a workspace was not recognised")
	}

	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html>some other site</html>`))
	}))
	defer other.Close()
	if answersAsWorkspace(other.URL) {
		t.Error("a site that is not a workspace was recognised as one")
	}
}
