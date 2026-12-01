package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/artifacts"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/auth"
	"github.com/MartinKerhat/AccessWorkspace/backend/internal/browserextinfo"
)

func (s *Server) handleBrowserExtensionRuntime(w http.ResponseWriter, r *http.Request) {
	packages, err := s.artifacts.ExtensionPackages(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	defaultDownloadURL := ""
	var allFiles []artifacts.Artifact
	for _, pkg := range packages {
		allFiles = append(allFiles, pkg.Files...)
		if defaultDownloadURL == "" && pkg.Status == "available" && pkg.DownloadURL != "" {
			defaultDownloadURL = pkg.DownloadURL
		}
	}
	requiredVersion := artifacts.NewestVersion(allFiles)
	if requiredVersion == "" {
		requiredVersion = browserextinfo.RequiredVersion
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"requiredVersion": requiredVersion,
		"browser":         "chromium",
		"downloadUrl":     defaultDownloadURL,
		"packages":        packages,
	})
}

func (s *Server) handleBrowserExtensionPortalMatch(w http.ResponseWriter, r *http.Request, user auth.User) {
	var input browserExtensionPortalURLInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	items, err := s.resources.ListPortalCredentialMatches(r.Context(), user, input.URL)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleBrowserExtensionPortalFill(w http.ResponseWriter, r *http.Request, user auth.User) {
	var input browserExtensionPortalFillInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	item, err := s.resources.FillPortalCredential(r.Context(), user, input.ResourceID, input.URL)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleBrowserExtensionConnectToken(w http.ResponseWriter, r *http.Request, user auth.User) {
	result, err := s.authenticator.IssueBrowserExtensionConnectToken(r.Context(), user, s.authenticator.Bootstrap().AuthMode)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// connectPageAllowed reports whether the page an extension was asked to
// connect from is this workspace's web app. An extension that does not name
// the page (older than 0.3.2) and a deployment without a configured frontend
// origin are let through as before.
func (s *Server) connectPageAllowed(pageOrigin string) bool {
	if strings.TrimSpace(pageOrigin) == "" {
		return true
	}
	frontend := originOf(s.frontendURL)
	if frontend == "" {
		return true
	}
	return originOf(pageOrigin) == frontend
}

// originOf reduces a URL to scheme://host in lower case, or "" when it is not
// an absolute URL.
func originOf(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
}

func (s *Server) handleBrowserExtensionConnectExchange(w http.ResponseWriter, r *http.Request) {
	var input browserExtensionConnectExchangeInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	// Any web page can ask an extension to connect. A page that is not this
	// workspace could hand it a connect token for the page author's own
	// account here, and the user's saved logins would then land in that
	// account. The extension names the page that asked; only this workspace's
	// own page may connect an extension to it.
	if !s.connectPageAllowed(input.WebAppOrigin) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "the browser extension can only be connected from this workspace's own page"})
		return
	}
	result, err := s.authenticator.ExchangeBrowserExtensionConnectToken(r.Context(), input.Token, input.InstallationID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":        result.Token,
		"user":         result.User,
		"authMode":     result.AuthMode,
		"capabilities": result.Capabilities,
	})
}
