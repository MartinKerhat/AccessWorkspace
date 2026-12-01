package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MartinKerhat/AccessWorkspace/backend/internal/auth"
)

func TestIPRateLimiterFixedWindow(t *testing.T) {
	base := time.Date(2026, 7, 9, 12, 0, 0, 0, time.UTC)
	limiter := newIPRateLimiter(3, time.Minute)

	// First 3 hits in the window pass; the 4th is blocked.
	for i := 0; i < 3; i++ {
		if !limiter.allow("1.2.3.4", base) {
			t.Fatalf("hit %d should be allowed", i+1)
		}
	}
	if limiter.allow("1.2.3.4", base) {
		t.Fatalf("4th hit in window must be blocked")
	}

	// A different key is independent.
	if !limiter.allow("5.6.7.8", base) {
		t.Fatalf("distinct key must have its own budget")
	}

	// After the window elapses, the key resets.
	if !limiter.allow("1.2.3.4", base.Add(time.Minute+time.Second)) {
		t.Fatalf("window should reset after it elapses")
	}
}

func TestClientIPForwardedFor(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/auth/login", nil)
	r.RemoteAddr = "10.0.0.1:5555"
	if got := clientIP(r); got != "10.0.0.1" {
		t.Fatalf("expected host from RemoteAddr, got %q", got)
	}
	r.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
	if got := clientIP(r); got != "203.0.113.9" {
		t.Fatalf("expected left-most XFF entry, got %q", got)
	}
}

// With TRUSTED_PROXY_HOPS set, the client address is the entry the proxies
// themselves added; whatever the client wrote into the header is ignored.
func TestClientIPWithTrustedProxyHops(t *testing.T) {
	t.Cleanup(func() { trustedProxyHops = trustedProxyHopsUnset })

	request := func(forwarded ...string) *http.Request {
		r := httptest.NewRequest("POST", "/api/auth/login", nil)
		r.RemoteAddr = "10.0.0.1:5555"
		for _, value := range forwarded {
			r.Header.Add("X-Forwarded-For", value)
		}
		return r
	}

	cases := []struct {
		name      string
		hops      int
		forwarded []string
		want      string
	}{
		{"no proxy: header ignored", 0, []string{"6.6.6.6"}, "10.0.0.1"},
		{"one proxy", 1, []string{"203.0.113.9"}, "203.0.113.9"},
		{"one proxy, client forged an entry", 1, []string{"6.6.6.6, 203.0.113.9"}, "203.0.113.9"},
		{"one proxy, forged entry in its own header line", 1, []string{"6.6.6.6", "203.0.113.9"}, "203.0.113.9"},
		{"two proxies", 2, []string{"203.0.113.9, 172.16.0.4"}, "203.0.113.9"},
		{"two proxies, client forged two entries", 2, []string{"6.6.6.6, 7.7.7.7, 203.0.113.9, 172.16.0.4"}, "203.0.113.9"},
		{"fewer entries than proxies: the connection itself", 2, []string{"203.0.113.9"}, "10.0.0.1"},
		{"no header at all", 1, nil, "10.0.0.1"},
	}
	for _, tc := range cases {
		trustedProxyHops = tc.hops
		if got := clientIP(request(tc.forwarded...)); got != tc.want {
			t.Errorf("%s: clientIP = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestNewServerAppliesProxyHopsAndAdminGroup(t *testing.T) {
	t.Cleanup(func() { trustedProxyHops = trustedProxyHopsUnset })

	two := 2
	server := NewServer(Dependencies{TrustedProxyHops: &two, AdminGroup: " workspace-admins "})
	if trustedProxyHops != 2 {
		t.Errorf("trustedProxyHops = %d, want 2", trustedProxyHops)
	}
	if server.adminGroup != "workspace-admins" {
		t.Errorf("adminGroup = %q, want workspace-admins", server.adminGroup)
	}

	server = NewServer(Dependencies{})
	if trustedProxyHops != trustedProxyHopsUnset {
		t.Errorf("without the setting the old behaviour must stay, got %d", trustedProxyHops)
	}
	if server.adminGroup != "ops-admins" {
		t.Errorf("default admin group = %q, want ops-admins", server.adminGroup)
	}
}

// anonymousAuth answers "nobody is signed in"; calling anything else panics.
type anonymousAuth struct {
	auth.Authenticator
}

func (anonymousAuth) CurrentUser(context.Context, *http.Request) (auth.User, error) {
	return auth.User{}, auth.ErrUnauthenticated
}

// A request body larger than the cap is cut off instead of being read.
func TestRequestBodyIsCapped(t *testing.T) {
	server := &Server{authenticator: anonymousAuth{}, authLimiter: newIPRateLimiter(1000, time.Minute)}
	body := strings.NewReader(`{"token":"` + strings.Repeat("a", maxRequestBodyBytes+10) + `"}`)
	r := httptest.NewRequest("POST", "/api/auth/browser-extension-connect-exchange", body)
	w := httptest.NewRecorder()
	server.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized body: status %d, want 400", w.Code)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}
