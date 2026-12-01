package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// fakeEntraConfig answers GetRuntime with a map, as the admin store does.
type fakeEntraConfig struct {
	AdminConfigProvider
	runtime map[string]any
}

func (f fakeEntraConfig) GetRuntime(context.Context) (any, error) { return f.runtime, nil }

func entraTestServer(authority string) *Server {
	return &Server{
		frontendURL: "https://workspace.example.com",
		adminConfig: fakeEntraConfig{runtime: map[string]any{
			"entraEnabled":      true,
			"entraConfigured":   true,
			"entraAuthority":    authority,
			"entraTenantId":     "tenant-1",
			"entraClientId":     "client-1",
			"entraClientSecret": "secret-1",
			"entraRedirectUri":  "https://workspace.example.com/api/auth/microsoft/callback",
			"entraGroupSource":  "claims",
		}},
	}
}

func cookieNamed(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("cookie %s was not set", name)
	return nil
}

func fakeIDToken(claims map[string]any) string {
	payload, _ := json.Marshal(claims)
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func TestMicrosoftStartSendsChallengeAndNonce(t *testing.T) {
	server := entraTestServer("https://login.example.test")
	recorder := httptest.NewRecorder()
	server.handleMicrosoftStart(recorder, httptest.NewRequest("GET", "/api/auth/microsoft/start", nil))

	if recorder.Code != http.StatusFound {
		t.Fatalf("status %d, want a redirect", recorder.Code)
	}
	target, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil {
		t.Fatalf("redirect target: %v", err)
	}
	if target.Host != "login.example.test" || target.Path != "/tenant-1/oauth2/v2.0/authorize" {
		t.Fatalf("redirected to %s", target)
	}
	query := target.Query()
	cookies := recorder.Result().Cookies()
	state := cookieNamed(t, cookies, microsoftStateCookie)
	verifier := cookieNamed(t, cookies, microsoftVerifierCookie)
	nonce := cookieNamed(t, cookies, microsoftNonceCookie)

	if query.Get("state") == "" || query.Get("state") != state.Value {
		t.Errorf("state in the request and in the cookie differ")
	}
	if query.Get("nonce") == "" || query.Get("nonce") != nonce.Value {
		t.Errorf("nonce in the request and in the cookie differ")
	}
	if query.Get("code_challenge_method") != "S256" {
		t.Errorf("code_challenge_method = %q, want S256", query.Get("code_challenge_method"))
	}
	if len(verifier.Value) < 43 {
		t.Errorf("verifier is %d characters, want at least 43", len(verifier.Value))
	}
	sum := sha256.Sum256([]byte(verifier.Value))
	if want := base64.RawURLEncoding.EncodeToString(sum[:]); query.Get("code_challenge") != want {
		t.Errorf("code_challenge is not the S256 hash of the verifier")
	}
	if strings.Contains(target.String(), verifier.Value) {
		t.Errorf("the verifier itself must not travel in the sign-in request")
	}
	for _, cookie := range []*http.Cookie{state, verifier, nonce} {
		if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != microsoftCookieMaxAge {
			t.Errorf("cookie %s: HttpOnly=%t Secure=%t SameSite=%v MaxAge=%d", cookie.Name, cookie.HttpOnly, cookie.Secure, cookie.SameSite, cookie.MaxAge)
		}
	}

	// A second start must not reuse any of the three values.
	second := httptest.NewRecorder()
	server.handleMicrosoftStart(second, httptest.NewRequest("GET", "/api/auth/microsoft/start", nil))
	for _, name := range []string{microsoftStateCookie, microsoftVerifierCookie, microsoftNonceCookie} {
		if cookieNamed(t, second.Result().Cookies(), name).Value == cookieNamed(t, cookies, name).Value {
			t.Errorf("%s was reused across two sign-in attempts", name)
		}
	}
}

func TestCheckMicrosoftNonce(t *testing.T) {
	if err := checkMicrosoftNonce(fakeIDToken(map[string]any{"nonce": "n-1"}), "n-1"); err != nil {
		t.Errorf("matching nonce refused: %v", err)
	}
	for name, token := range map[string]string{
		"another nonce": fakeIDToken(map[string]any{"nonce": "n-2"}),
		"no nonce":      fakeIDToken(map[string]any{"oid": "x"}),
		"not a token":   "garbage",
		"empty":         "",
	} {
		if err := checkMicrosoftNonce(token, "n-1"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The callback hands the verifier to the token endpoint and refuses tokens
// that carry another sign-in's nonce. (The success path continues to
// Microsoft Graph and is not exercised here.)
func TestMicrosoftCallbackSendsVerifierAndChecksNonce(t *testing.T) {
	var received url.Values
	tokenEndpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		received = r.PostForm
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": "at",
			"id_token":     fakeIDToken(map[string]any{"oid": "u1", "nonce": "nonce-of-another-attempt"}),
		})
	}))
	defer tokenEndpoint.Close()
	server := entraTestServer(tokenEndpoint.URL)

	request := httptest.NewRequest("GET", "/api/auth/microsoft/callback?code=the-code&state=state-1", nil)
	request.AddCookie(&http.Cookie{Name: microsoftStateCookie, Value: "state-1"})
	request.AddCookie(&http.Cookie{Name: microsoftVerifierCookie, Value: "verifier-1"})
	request.AddCookie(&http.Cookie{Name: microsoftNonceCookie, Value: "nonce-1"})
	recorder := httptest.NewRecorder()
	server.handleMicrosoftCallback(recorder, request)

	if received.Get("code") != "the-code" || received.Get("code_verifier") != "verifier-1" {
		t.Fatalf("token request carried code=%q code_verifier=%q", received.Get("code"), received.Get("code_verifier"))
	}
	if location := recorder.Header().Get("Location"); !strings.Contains(location, "authError=invalid_microsoft_nonce") {
		t.Fatalf("tokens with another nonce were not refused: redirected to %s", location)
	}
	for _, name := range []string{microsoftStateCookie, microsoftVerifierCookie, microsoftNonceCookie} {
		if cookie := cookieNamed(t, recorder.Result().Cookies(), name); cookie.MaxAge >= 0 || cookie.Value != "" {
			t.Errorf("%s was not cleared after the callback", name)
		}
	}
}

func TestMicrosoftCallbackRefusesForeignState(t *testing.T) {
	called := false
	tokenEndpoint := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer tokenEndpoint.Close()
	server := entraTestServer(tokenEndpoint.URL)

	request := httptest.NewRequest("GET", "/api/auth/microsoft/callback?code=the-code&state=planted", nil)
	request.AddCookie(&http.Cookie{Name: microsoftStateCookie, Value: "state-1"})
	recorder := httptest.NewRecorder()
	server.handleMicrosoftCallback(recorder, request)

	if location := recorder.Header().Get("Location"); !strings.Contains(location, "authError=invalid_microsoft_state") {
		t.Fatalf("redirected to %s", location)
	}
	if called {
		t.Fatal("the code was exchanged although the state did not match")
	}
}
