package launcher

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/MartinKerhat/AccessWorkspace/launcher/internal/launcherinfo"
)

// The launcher is a single, deployment-agnostic artifact: the same binary is
// downloaded from any Access Workspace deployment. It therefore learns which
// workspace to talk to at runtime rather than having a URL baked in.
//
// Every launch payload carries an absolute launcherResolveUrl pointing at the
// deployment that issued it. We derive the workspace origin from that URL and
// persist it here, so deployment-wide prerequisites (RDP publisher trust) can
// be fetched from the same deployment on the next RDP launch — no hardcoded URL.
//
// The same file is the list of workspaces this launcher works for. A launch
// request can come from any web page (the bridge is reachable from the
// browser), and whoever answers the resolve URL decides what gets started on
// this computer. So the launcher only redeems tickets at an origin it already
// knows: the first workspace it ever resolves a launch from is adopted as it
// is, and any other origin needs the user's yes once.

type workspaceConfig struct {
	// BaseURL is the workspace the launcher last handled a launch from.
	BaseURL string `json:"baseUrl"`
	// KnownOrigins lists every workspace the launcher may redeem tickets at.
	// Files written before this field existed carry BaseURL only; that origin
	// counts as known.
	KnownOrigins []string `json:"knownOrigins,omitempty"`
}

func workspaceConfigPath() (string, error) {
	dir, err := launcherDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "workspace.json"), nil
}

func loadWorkspaceConfig() workspaceConfig {
	path, err := workspaceConfigPath()
	if err != nil {
		return workspaceConfig{}
	}
	bytes, err := os.ReadFile(path)
	if err != nil {
		return workspaceConfig{}
	}
	var config workspaceConfig
	if err := json.Unmarshal(bytes, &config); err != nil {
		return workspaceConfig{}
	}
	config.BaseURL = strings.TrimRight(strings.TrimSpace(config.BaseURL), "/")
	return config
}

func saveWorkspaceConfig(config workspaceConfig) error {
	dir, err := launcherDataDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path, err := workspaceConfigPath()
	if err != nil {
		return err
	}
	bytes, err := json.Marshal(config)
	if err != nil {
		return err
	}
	return os.WriteFile(path, bytes, 0o600)
}

// knownOrigins returns every origin the launcher works for, normalized and
// without duplicates.
func (c workspaceConfig) knownOrigins() []string {
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range append([]string{c.BaseURL}, c.KnownOrigins...) {
		origin := originFromURL(raw)
		if origin == "" || seen[origin] {
			continue
		}
		seen[origin] = true
		out = append(out, origin)
	}
	return out
}

func (c workspaceConfig) knows(origin string) bool {
	for _, known := range c.knownOrigins() {
		if known == origin {
			return true
		}
	}
	return false
}

// rememberWorkspaceBaseURL persists the workspace origin (scheme://host) derived
// from a launch resolve URL, as the current workspace and as a known one.
// Best-effort: any failure is ignored, since a launch that already resolved
// must not fail over its bookkeeping.
func rememberWorkspaceBaseURL(resolveURL string) {
	origin := originFromURL(resolveURL)
	if origin == "" {
		return
	}
	config := loadWorkspaceConfig()
	if config.BaseURL == origin && config.knows(origin) && len(config.KnownOrigins) > 0 {
		return
	}
	known := config.knownOrigins()
	if !config.knows(origin) {
		known = append(known, origin)
	}
	_ = saveWorkspaceConfig(workspaceConfig{BaseURL: origin, KnownOrigins: known})
}

// loadWorkspaceBaseURL returns the last persisted workspace origin, or "" if the
// launcher has not handled a launch from any deployment yet.
func loadWorkspaceBaseURL() string {
	return loadWorkspaceConfig().BaseURL
}

func originFromURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
}

// ticketPathMarker is the part of the resolve URL every workspace shares; the
// API prefix in front of it depends on the deployment.
const ticketPathMarker = "/launcher/tickets/"

// workspaceOriginForResolveURL checks that a resolve URL can be a workspace's
// ticket endpoint and returns its origin. Workspaces are served over https;
// plain http is accepted only for a workspace on this computer (local
// development).
func workspaceOriginForResolveURL(resolveURL string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(resolveURL))
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("the launch request names a workspace address that is not a URL")
	}
	if parsed.User != nil {
		return "", fmt.Errorf("the launch request names a workspace address with embedded credentials")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !isLoopbackHost(parsed.Hostname()) {
			return "", fmt.Errorf("the launch request names a workspace over plain http (%s) — the launcher only talks to a workspace over https", parsed.Host)
		}
	default:
		return "", fmt.Errorf("the launch request names a workspace address that is not http or https")
	}
	if !strings.Contains(parsed.Path, ticketPathMarker) {
		return "", fmt.Errorf("the launch request does not point at a workspace ticket")
	}
	return originFromURL(resolveURL), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// installSourcePattern finds the workspace address a workspace puts into the
// name of the Windows launcher it serves: "…@workspace.example.com.exe", with
// a port as "_8443". Browsers add " (1)" to a repeated download.
var installSourcePattern = regexp.MustCompile(`(?i)@([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?:_([0-9]{1,5}))?(?:\s*\(\d+\))?\.exe$`)

// installSourceOrigin returns the workspace origin named in an installer's
// file name, or "" when the name carries none.
func installSourceOrigin(fileName string) string {
	match := installSourcePattern.FindStringSubmatch(strings.TrimSpace(fileName))
	if match == nil {
		return ""
	}
	host := strings.ToLower(match[1])
	scheme := "https"
	if isLoopbackHost(host) {
		scheme = "http"
	}
	if match[2] != "" {
		host += ":" + match[2]
	}
	return scheme + "://" + host
}

// answersAsWorkspace reports whether an Access Workspace answers at origin. A
// variable so tests can answer.
var answersAsWorkspace = func(origin string) bool {
	client := workspaceHTTPClient()
	client.Timeout = 5 * time.Second
	response, err := client.Get(origin + launcherinfo.RuntimePath)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return false
	}
	var runtime struct {
		RequiredVersion string `json:"requiredVersion"`
		LaunchURL       string `json:"launchUrl"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&runtime); err != nil {
		return false
	}
	return runtime.RequiredVersion != "" && runtime.LaunchURL != ""
}

// RememberInstallSource records the workspace an installer was downloaded
// from as one this launcher works for, so the user is never asked about it.
// The address comes from the installer's file name, which a workspace sets on
// the download; it is recorded only when a workspace really answers there, so
// a name that carries an address this computer cannot use (a proxy's internal
// host name, say) changes nothing. Best-effort and silent: without it the
// launcher behaves as it does for any first workspace.
func RememberInstallSource(installerPath string) {
	origin := installSourceOrigin(filepath.Base(installerPath))
	if origin == "" {
		return
	}
	config := loadWorkspaceConfig()
	if config.knows(origin) {
		return
	}
	if !answersAsWorkspace(origin) {
		Logf("workspace: installer names %s, but no workspace answered there; not recorded", origin)
		return
	}
	config.KnownOrigins = append(config.knownOrigins(), origin)
	if err := saveWorkspaceConfig(config); err != nil {
		Logf("workspace: could not record %s from the installer name: %v", origin, err)
		return
	}
	Logf("workspace: %s recorded from the installer name", origin)
}

var (
	// workspaceQuestion keeps a second question from opening while one is on
	// screen; a page cannot stack dialogs.
	workspaceQuestion sync.Mutex
	// refusedOrigins remembers a "no" for as long as this process runs, so the
	// same page cannot ask again and again.
	refusedOrigins   = map[string]bool{}
	refusedOriginsMu sync.Mutex
)

// confirmNewWorkspace asks the user whether the launcher may work for a
// workspace it has not seen before. A variable so tests can answer.
var confirmNewWorkspace = func(origin string) bool {
	return askLauncherYesNo(
		"A web page asked the Access Workspace Launcher to open a connection for a workspace this computer has not used before:\n\n"+
			origin+"\n\n"+
			"Allow this workspace to start connections on this computer?\n\n"+
			"Choose No unless you just clicked Connect in your own Access Workspace.",
		"Access Workspace Launcher",
	)
}

// allowWorkspaceOrigin decides whether a ticket may be redeemed at origin.
// Known workspaces pass; the very first workspace passes and is recorded once
// its ticket resolves; anything else needs the user's yes, which is recorded.
func allowWorkspaceOrigin(origin string) error {
	config := loadWorkspaceConfig()
	if config.knows(origin) || len(config.knownOrigins()) == 0 {
		return nil
	}

	refusal := fmt.Errorf("the launcher on this computer has not been allowed to work for %s — if that is your Access Workspace, start the connection again and answer Yes when the launcher asks", origin)

	refusedOriginsMu.Lock()
	refused := refusedOrigins[origin]
	refusedOriginsMu.Unlock()
	if refused {
		return refusal
	}

	if !workspaceQuestion.TryLock() {
		return refusal
	}
	defer workspaceQuestion.Unlock()

	// Another request may have settled this while the lock was taken.
	config = loadWorkspaceConfig()
	if config.knows(origin) {
		return nil
	}
	Logf("workspace: asking whether %s may use this launcher", origin)
	if !confirmNewWorkspace(origin) {
		Logf("workspace: %s refused", origin)
		refusedOriginsMu.Lock()
		refusedOrigins[origin] = true
		refusedOriginsMu.Unlock()
		return refusal
	}
	Logf("workspace: %s allowed", origin)
	config.KnownOrigins = append(config.knownOrigins(), origin)
	if err := saveWorkspaceConfig(config); err != nil {
		Logf("workspace: could not record %s: %v", origin, err)
	}
	return nil
}
