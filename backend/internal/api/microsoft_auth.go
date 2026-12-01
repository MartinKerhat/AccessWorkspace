package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/auth"
	"github.com/google/uuid"
)

type microsoftTokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
	Scope       string `json:"scope"`
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

type microsoftProfile struct {
	ID                string `json:"id"`
	DisplayName       string `json:"displayName"`
	Mail              string `json:"mail"`
	UserPrincipalName string `json:"userPrincipalName"`
}

type microsoftGroupsResponse struct {
	Value []struct {
		ID          string `json:"id"`
		DisplayName string `json:"displayName"`
	} `json:"value"`
}

type microsoftIDTokenClaims struct {
	OID               string   `json:"oid"`
	Name              string   `json:"name"`
	Email             string   `json:"email"`
	PreferredUsername string   `json:"preferred_username"`
	Groups            []string `json:"groups"`
	Nonce             string   `json:"nonce"`
}

// The sign-in round trip carries three short-lived cookies between "start"
// and "callback":
//
//   - state: returned by Microsoft in the callback URL and compared here, so
//     a callback that this browser did not start is refused.
//   - PKCE verifier: its hash went to Microsoft with the sign-in request, and
//     the verifier itself goes with the code exchange. An authorization code
//     that leaked or was planted is useless without it.
//   - nonce: went to Microsoft with the sign-in request and comes back inside
//     the ID token, tying the tokens to this one sign-in attempt.
const (
	microsoftStateCookie    = "aw_ms_state"
	microsoftVerifierCookie = "aw_ms_verifier"
	microsoftNonceCookie    = "aw_ms_nonce"
	microsoftCookieMaxAge   = 600
)

// setMicrosoftFlowCookie sets (or, with an empty value, clears) one of them.
// Secure like the session cookie: browsers treat http://localhost as
// trustworthy, so local development still works.
func setMicrosoftFlowCookie(w http.ResponseWriter, name string, value string) {
	maxAge := microsoftCookieMaxAge
	if value == "" {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})
}

// newPKCEVerifier returns a fresh code verifier (43 URL-safe characters from
// 32 random bytes) and its S256 challenge.
func newPKCEVerifier() (verifier string, challenge string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// checkMicrosoftNonce compares the nonce inside the ID token with the one this
// browser was given when the sign-in started.
func checkMicrosoftNonce(idToken string, expected string) error {
	claims, err := parseMicrosoftIDToken(idToken)
	if err != nil {
		return fmt.Errorf("read id token: %w", err)
	}
	if claims.Nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expected)) != 1 {
		return errors.New("the id token does not carry this sign-in's nonce")
	}
	return nil
}

func exchangeMicrosoftCode(ctx context.Context, config any, code string, codeVerifier string) (microsoftTokenResponse, error) {
	endpoint := fmt.Sprintf("%s/%s/oauth2/v2.0/token",
		strings.TrimRight(adminString(config, "Authority", "entraAuthority"), "/"),
		adminString(config, "TenantID", "entraTenantId"),
	)

	form := url.Values{}
	form.Set("client_id", adminString(config, "ClientID", "entraClientId"))
	form.Set("client_secret", adminString(config, "ClientSecret", "entraClientSecret"))
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", adminString(config, "RedirectURI", "entraRedirectUri"))
	form.Set("scope", microsoftScopes(config))
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return microsoftTokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	response, err := http.DefaultClient.Do(req)
	if err != nil {
		return microsoftTokenResponse{}, err
	}
	defer response.Body.Close()

	var payload microsoftTokenResponse
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return microsoftTokenResponse{}, err
	}
	if response.StatusCode >= 400 {
		if payload.Description != "" {
			return microsoftTokenResponse{}, fmt.Errorf("microsoft token exchange failed: %s", payload.Description)
		}
		if payload.Error != "" {
			return microsoftTokenResponse{}, fmt.Errorf("microsoft token exchange failed: %s", payload.Error)
		}
		return microsoftTokenResponse{}, fmt.Errorf("microsoft token exchange failed with status %d", response.StatusCode)
	}
	return payload, nil
}

func resolveMicrosoftUser(ctx context.Context, config any, tokens microsoftTokenResponse, adminGroup string) (auth.User, error) {
	if strings.TrimSpace(adminGroup) == "" {
		adminGroup = defaultAdminGroup
	}
	profile, err := fetchMicrosoftProfile(ctx, tokens.AccessToken)
	if err != nil {
		return auth.User{}, err
	}

	groupSource := adminString(config, "GroupSource", "entraGroupSource")
	groups := []string{}
	if groupSource == "graph" {
		groups, err = fetchMicrosoftGroups(ctx, tokens.AccessToken)
		if err != nil {
			return auth.User{}, err
		}
	} else {
		groups, err = groupsFromIDToken(tokens.IDToken)
		if err != nil {
			return auth.User{}, err
		}
	}

	email := profile.Mail
	if email == "" {
		email = profile.UserPrincipalName
	}

	user := auth.User{
		ID:      profile.ID,
		Name:    profile.DisplayName,
		Email:   email,
		Groups:  groups,
		IsAdmin: slicesContains(groups, adminGroup),
	}
	if user.Name == "" || user.Email == "" {
		claims, err := parseMicrosoftIDToken(tokens.IDToken)
		if err == nil {
			if user.Name == "" {
				user.Name = claims.Name
			}
			if user.Email == "" {
				user.Email = claims.Email
				if user.Email == "" {
					user.Email = claims.PreferredUsername
				}
			}
			if user.ID == "" {
				user.ID = claims.OID
			}
		}
	}

	if user.ID == "" {
		user.ID = user.Email
	}
	return user, nil
}

func fetchMicrosoftProfile(ctx context.Context, accessToken string) (microsoftProfile, error) {
	return callMicrosoftJSON[microsoftProfile](ctx, "https://graph.microsoft.com/v1.0/me?$select=id,displayName,mail,userPrincipalName", accessToken)
}

func fetchMicrosoftGroups(ctx context.Context, accessToken string) ([]string, error) {
	payload, err := callMicrosoftJSON[microsoftGroupsResponse](ctx, "https://graph.microsoft.com/v1.0/me/transitiveMemberOf/microsoft.graph.group?$select=id,displayName", accessToken)
	if err != nil {
		return nil, err
	}

	groups := make([]string, 0, len(payload.Value))
	for _, item := range payload.Value {
		if item.ID != "" {
			groups = append(groups, item.ID)
			continue
		}
		if item.DisplayName != "" {
			groups = append(groups, item.DisplayName)
		}
	}
	return groups, nil
}

func callMicrosoftJSON[T any](ctx context.Context, endpoint string, accessToken string) (T, error) {
	var zero T

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return zero, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	response, err := http.DefaultClient.Do(req)
	if err != nil {
		return zero, err
	}
	defer response.Body.Close()

	if response.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
		return zero, fmt.Errorf("microsoft graph request failed: %s", strings.TrimSpace(string(body)))
	}

	var payload T
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return zero, err
	}
	return payload, nil
}

func parseMicrosoftIDToken(idToken string) (microsoftIDTokenClaims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) < 2 {
		return microsoftIDTokenClaims{}, fmt.Errorf("invalid id token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return microsoftIDTokenClaims{}, err
	}

	var claims microsoftIDTokenClaims
	if err := json.NewDecoder(bytes.NewReader(payload)).Decode(&claims); err != nil {
		return microsoftIDTokenClaims{}, err
	}
	return claims, nil
}

func groupsFromIDToken(idToken string) ([]string, error) {
	claims, err := parseMicrosoftIDToken(idToken)
	if err != nil {
		return nil, err
	}
	return claims.Groups, nil
}

func microsoftScopes(config any) string {
	base := []string{"openid", "profile", "email", "offline_access", "User.Read"}
	if adminString(config, "GroupSource", "entraGroupSource") == "graph" {
		base = append(base, "GroupMember.Read.All")
	}
	return strings.Join(base, " ")
}

func slicesContains(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}

func (s *Server) handleMicrosoftStart(w http.ResponseWriter, r *http.Request) {
	configAny, err := s.adminConfig.GetRuntime(r.Context())
	if err != nil {
		log.Printf("microsoft auth start: load config failed: %v", err)
		http.Redirect(w, r, s.frontendURL+"?authError=config_load_failed", http.StatusFound)
		return
	}

	enabled := adminBool(configAny, "Enabled", "entraEnabled")
	configured := adminBool(configAny, "Configured", "entraConfigured")
	if !enabled || !configured {
		log.Printf("microsoft auth start: unavailable enabled=%t configured=%t", enabled, configured)
		http.Redirect(w, r, s.frontendURL+"?authError=microsoft_login_not_available", http.StatusFound)
		return
	}

	authority := strings.TrimRight(adminString(configAny, "Authority", "entraAuthority"), "/")
	tenantID := adminString(configAny, "TenantID", "entraTenantId")
	clientID := adminString(configAny, "ClientID", "entraClientId")
	redirectURI := adminString(configAny, "RedirectURI", "entraRedirectUri")

	if authority == "" || tenantID == "" || clientID == "" || redirectURI == "" {
		log.Printf("microsoft auth start: incomplete config authority=%t tenant=%t client=%t redirect=%t",
			authority != "", tenantID != "", clientID != "", redirectURI != "")
		http.Redirect(w, r, s.frontendURL+"?authError=microsoft_login_not_configured", http.StatusFound)
		return
	}

	state := uuid.NewString()
	authURL, err := url.Parse(fmt.Sprintf("%s/%s/oauth2/v2.0/authorize", authority, tenantID))
	if err != nil {
		log.Printf("microsoft auth start: invalid authority %q: %v", authority, err)
		http.Redirect(w, r, s.frontendURL+"?authError=invalid_microsoft_authority", http.StatusFound)
		return
	}

	query := authURL.Query()
	query.Set("client_id", clientID)
	query.Set("response_type", "code")
	query.Set("redirect_uri", redirectURI)
	query.Set("response_mode", "query")
	verifier, challenge, err := newPKCEVerifier()
	if err != nil {
		log.Printf("microsoft auth start: could not create a PKCE verifier: %v", err)
		http.Redirect(w, r, s.frontendURL+"?authError=config_load_failed", http.StatusFound)
		return
	}
	nonce := uuid.NewString()

	query.Set("scope", microsoftScopes(configAny))
	query.Set("state", state)
	query.Set("nonce", nonce)
	query.Set("code_challenge", challenge)
	query.Set("code_challenge_method", "S256")
	authURL.RawQuery = query.Encode()

	setMicrosoftFlowCookie(w, microsoftStateCookie, state)
	setMicrosoftFlowCookie(w, microsoftVerifierCookie, verifier)
	setMicrosoftFlowCookie(w, microsoftNonceCookie, nonce)

	log.Printf("microsoft auth start: redirecting to authorize endpoint tenant=%s redirect_uri=%s group_source=%s",
		tenantID, redirectURI, adminString(configAny, "GroupSource", "entraGroupSource"))
	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

func (s *Server) handleMicrosoftCallback(w http.ResponseWriter, r *http.Request) {
	if errorCode := r.URL.Query().Get("error"); errorCode != "" {
		log.Printf("microsoft auth callback: provider returned error=%s description=%s",
			errorCode, r.URL.Query().Get("error_description"))
		http.Redirect(w, r, s.frontendURL+"?authError="+url.QueryEscape(errorCode), http.StatusFound)
		return
	}

	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	// A sign-in that started before this version was deployed has a state
	// cookie but neither of the other two. It is let through as it was
	// started: Microsoft got no challenge for it, so it expects no verifier.
	verifier, nonce := "", ""
	if cookie, cookieErr := r.Cookie(microsoftVerifierCookie); cookieErr == nil {
		verifier = cookie.Value
	}
	if cookie, cookieErr := r.Cookie(microsoftNonceCookie); cookieErr == nil {
		nonce = cookie.Value
	}
	setMicrosoftFlowCookie(w, microsoftVerifierCookie, "")
	setMicrosoftFlowCookie(w, microsoftNonceCookie, "")

	stateCookie, err := r.Cookie(microsoftStateCookie)
	if err != nil || stateCookie.Value == "" || stateCookie.Value != state {
		log.Printf("microsoft auth callback: invalid state cookie_present=%t state_match=%t err=%v",
			err == nil && stateCookie != nil,
			err == nil && stateCookie != nil && stateCookie.Value == state,
			err)
		http.Redirect(w, r, s.frontendURL+"?authError=invalid_microsoft_state", http.StatusFound)
		return
	}

	setMicrosoftFlowCookie(w, microsoftStateCookie, "")

	if code == "" {
		log.Printf("microsoft auth callback: missing authorization code")
		http.Redirect(w, r, s.frontendURL+"?authError=missing_microsoft_code", http.StatusFound)
		return
	}

	configAny, err := s.adminConfig.GetRuntime(r.Context())
	if err != nil {
		log.Printf("microsoft auth callback: load config failed: %v", err)
		http.Redirect(w, r, s.frontendURL+"?authError=config_load_failed", http.StatusFound)
		return
	}

	tokens, err := exchangeMicrosoftCode(r.Context(), configAny, code, verifier)
	if err != nil {
		log.Printf("microsoft auth callback: token exchange failed: %v", err)
		http.Redirect(w, r, s.frontendURL+"?authError=microsoft_token_exchange_failed", http.StatusFound)
		return
	}
	if nonce != "" {
		if err := checkMicrosoftNonce(tokens.IDToken, nonce); err != nil {
			log.Printf("microsoft auth callback: nonce check failed: %v", err)
			http.Redirect(w, r, s.frontendURL+"?authError=invalid_microsoft_nonce", http.StatusFound)
			return
		}
	}

	user, err := resolveMicrosoftUser(r.Context(), configAny, tokens, s.adminGroup)
	if err != nil {
		log.Printf("microsoft auth callback: user resolution failed: %v", err)
		http.Redirect(w, r, s.frontendURL+"?authError=microsoft_user_resolution_failed", http.StatusFound)
		return
	}

	result, err := s.authenticator.IssueSession(r.Context(), user, auth.ModeEntra)
	if err != nil {
		log.Printf("microsoft auth callback: session creation failed for user=%s: %v", user.ID, err)
		if errors.Is(err, auth.ErrBlocked) {
			http.Redirect(w, r, s.frontendURL+"?authError=user_blocked", http.StatusFound)
			return
		}
		http.Redirect(w, r, s.frontendURL+"?authError=microsoft_session_failed", http.StatusFound)
		return
	}

	log.Printf("microsoft auth callback: signed in user=%s email=%s groups=%d", user.ID, user.Email, len(user.Groups))
	// The session travels in the httpOnly cookie — never in the redirect URL
	// (query tokens land in browser history and proxy logs).
	s.setSessionCookie(w, result.Token)
	http.Redirect(w, r, s.frontendURL, http.StatusFound)
}
