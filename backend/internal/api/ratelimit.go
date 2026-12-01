package api

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ipRateLimiter is a small fixed-window per-key limiter guarding the sensitive
// auth endpoints against online guessing from a single source. It is
// in-memory, so the limit is per replica — the persistent account lockout in
// the auth layer is the cross-replica guarantee; this is defense-in-depth and
// a cheap DoS brake. Keyed by client IP.
type ipRateLimiter struct {
	mu        sync.Mutex
	windows   map[string]*rateWindow
	limit     int
	window    time.Duration
	lastSwept time.Time
}

type rateWindow struct {
	count   int
	resetAt time.Time
}

func newIPRateLimiter(limit int, window time.Duration) *ipRateLimiter {
	return &ipRateLimiter{
		windows: map[string]*rateWindow{},
		limit:   limit,
		window:  window,
	}
}

// allow records a hit for key and reports whether it is within the limit.
func (l *ipRateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Opportunistic sweep of expired windows so the map cannot grow without
	// bound under a spray of distinct source IPs.
	if now.Sub(l.lastSwept) > l.window {
		for k, w := range l.windows {
			if now.After(w.resetAt) {
				delete(l.windows, k)
			}
		}
		l.lastSwept = now
	}

	w, ok := l.windows[key]
	if !ok || now.After(w.resetAt) {
		l.windows[key] = &rateWindow{count: 1, resetAt: now.Add(l.window)}
		return true
	}
	if w.count >= l.limit {
		return false
	}
	w.count++
	return true
}

// trustedProxyHopsUnset means TRUSTED_PROXY_HOPS was not configured.
const trustedProxyHopsUnset = -1

// trustedProxyHops is how many proxies in front of the backend append to
// X-Forwarded-For (TRUSTED_PROXY_HOPS). Set once when the server is built.
var trustedProxyHops = trustedProxyHopsUnset

// clientIP extracts the caller's address for throttling, session records and
// audit entries.
//
// Every proxy on the way appends the address it received the request from to
// X-Forwarded-For; whatever a client put into the header itself stays at the
// left. With N trusted proxies the client's real address is therefore the
// N-th entry from the right, and nothing further left can be believed:
//
//   - N = 0: nothing in front; the header is ignored.
//   - N ≥ 1: the N-th entry from the right. A header with fewer entries did
//     not come through all the proxies, so the connection's own address is
//     used.
//   - not configured: the left-most entry, as before. That entry is the
//     client's own claim wherever the proxy appends instead of replacing, so
//     per-address throttling can be dodged and recorded addresses forged
//     until the setting is made.
func clientIP(r *http.Request) string {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remote = host
	}
	if trustedProxyHops == 0 {
		return remote
	}
	entries := []string{}
	for _, value := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(value, ",") {
			if part = strings.TrimSpace(part); part != "" {
				entries = append(entries, part)
			}
		}
	}
	if len(entries) == 0 {
		return remote
	}
	if trustedProxyHops == trustedProxyHopsUnset {
		return entries[0]
	}
	if len(entries) < trustedProxyHops {
		return remote
	}
	return entries[len(entries)-trustedProxyHops]
}
