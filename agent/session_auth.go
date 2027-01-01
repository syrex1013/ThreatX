package agent

import (
	"net/http"
	"sync/atomic"
)

// SessionAuthHook hot-swaps known stale auth-session header values in an
// outgoing request for host. The server wires it from the capture proxy's
// session manager; nil disables the swap.
type SessionAuthHook func(host string, h http.Header)

var sessionAuthHook atomic.Pointer[SessionAuthHook]

// SetSessionAuthHook installs (or clears, with nil) the auth-session header
// swap hook used by probeHTTPClient and the impersonation tools.
func SetSessionAuthHook(fn func(host string, h http.Header)) {
	if fn == nil {
		sessionAuthHook.Store(nil)
		return
	}
	h := SessionAuthHook(fn)
	sessionAuthHook.Store(&h)
}

func getSessionAuthHook() SessionAuthHook {
	if p := sessionAuthHook.Load(); p != nil {
		return *p
	}
	return nil
}

// withSessionAuth wraps client's transport so every outgoing request gets the
// fresh session values for its host before it is sent.
func withSessionAuth(client *http.Client) *http.Client {
	hook := getSessionAuthHook()
	if client == nil || hook == nil {
		return client
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	cp := *client
	cp.Transport = &sessionAuthTransport{base: base, hook: hook}
	return &cp
}

type sessionAuthTransport struct {
	base http.RoundTripper
	hook SessionAuthHook
}

func (t *sessionAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return t.base.RoundTrip(req)
	}
	clone := req.Clone(req.Context())
	if clone.Header == nil {
		clone.Header = http.Header{}
	}
	t.hook(req.URL.Hostname(), clone.Header)
	return t.base.RoundTrip(clone)
}

// applySessionAuthMap applies the same swap to a flat header map (the curl_cffi
// impersonation tools pass map[string]string).
func applySessionAuthMap(host string, headers map[string]string) map[string]string {
	hook := getSessionAuthHook()
	if hook == nil || len(headers) == 0 {
		return headers
	}
	h := make(http.Header, len(headers))
	for k, v := range headers {
		h.Set(k, v)
	}
	hook(host, h)
	out := make(map[string]string, len(h))
	for k := range h {
		out[k] = h.Get(k)
	}
	return out
}
