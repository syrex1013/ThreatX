package traffic

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func waitAuthRefreshed(t *testing.T, set *AuthSessionSet, id int64) AuthSessionState {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if st, ok := set.State(id); ok && st.Refreshes >= 1 {
			return st
		}
		if time.Now().After(deadline) {
			st, _ := set.State(id)
			t.Fatalf("session %d was not refreshed: %+v", id, st)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A stale session value is swapped for the fresh one; another role's cookie and
// unauthenticated requests are left alone.
func TestAuthSessionValueScopedSwap(t *testing.T) {
	var refreshes atomic.Int64
	refreshFn := func(ctx context.Context, rule AuthSessionRule, current AuthCreds) (AuthCreds, error) {
		refreshes.Add(1)
		return AuthCreds{
			Cookies: map[string]string{"sid": "new", "csrf": "fresh"},
			Headers: map[string]string{"Authorization": "Bearer new", "X-CSRF-Token": "tok-new"},
		}, nil
	}
	set := NewAuthSessionSet()
	set.Update([]AuthSessionRule{{
		ID: 1, Name: "app", Enabled: true, Host: "api.example.test",
		Statuses: []int{401}, WindowSeconds: 60, Threshold: 2, CooldownSeconds: 60, TimeoutSeconds: 10,
	}}, refreshFn)

	stale := http.Header{}
	stale.Set("Cookie", "sid=old; theme=dark")
	stale.Set("Authorization", "Bearer old")
	stale.Set("X-CSRF-Token", "tok-old")
	set.ObserveResponse("api.example.test", 401, stale)
	if st, _ := set.State(1); st.Triggers != 0 {
		t.Fatalf("triggered below threshold: %+v", st)
	}
	set.ObserveResponse("api.example.test", 401, stale)
	waitAuthRefreshed(t, set, 1)
	if refreshes.Load() != 1 {
		t.Fatalf("refresh calls = %d, want 1", refreshes.Load())
	}

	// The stale request is hot-swapped: managed cookies/headers are fresh,
	// unrelated cookies survive.
	h := http.Header{}
	h.Set("Cookie", "sid=old; theme=dark")
	h.Set("Authorization", "Bearer old")
	h.Set("X-CSRF-Token", "tok-old")
	set.ApplyRequest("api.example.test", h)
	if got := h.Get("Cookie"); got != "sid=new; theme=dark" {
		t.Fatalf("Cookie after swap = %q, want %q", got, "sid=new; theme=dark")
	}
	if got := h.Get("Authorization"); got != "Bearer new" {
		t.Fatalf("Authorization after swap = %q", got)
	}
	if got := h.Get("X-CSRF-Token"); got != "tok-new" {
		t.Fatalf("X-CSRF-Token after swap = %q", got)
	}

	// Another role's cookie is not the session's value: untouched.
	other := http.Header{}
	other.Set("Cookie", "sid=userb")
	other.Set("Authorization", "Bearer userb")
	set.ApplyRequest("api.example.test", other)
	if got := other.Get("Cookie"); got != "sid=userb" {
		t.Fatalf("foreign Cookie was rewritten to %q", got)
	}
	if got := other.Get("Authorization"); got != "Bearer userb" {
		t.Fatalf("foreign Authorization was rewritten to %q", got)
	}

	// An unauthenticated request gets nothing added.
	anon := http.Header{}
	set.ApplyRequest("api.example.test", anon)
	if len(anon) != 0 {
		t.Fatalf("anonymous request got headers: %v", anon)
	}

	// A 401 for another role does not feed the spike counter.
	set.ObserveResponse("api.example.test", 401, other)
	if st, _ := set.State(1); st.Triggers != 1 {
		t.Fatalf("foreign-role 401 triggered a refresh: %+v", st)
	}
}

// End-to-end through the real recording proxy: a stale cookie gets 401, the
// spike triggers the refresh, and the next request is swapped to the fresh
// cookie automatically.
func TestAuthSessionProxyHotSwap(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie := r.Header.Get("Cookie")
		mu.Lock()
		seen = append(seen, cookie)
		mu.Unlock()
		if !strings.Contains(cookie, "sid=new") {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, "unauthorized")
			return
		}
		io.WriteString(w, "ok")
	}))
	t.Cleanup(target.Close)

	tr, _, proxyURL := startProxy(t)
	refreshed := make(chan struct{}, 1)
	refreshFn := func(ctx context.Context, rule AuthSessionRule, current AuthCreds) (AuthCreds, error) {
		refreshed <- struct{}{}
		return AuthCreds{Cookies: map[string]string{"sid": "new"}}, nil
	}
	set := NewAuthSessionSet()
	set.Update([]AuthSessionRule{{
		ID: 7, Name: "app", Enabled: true, Host: "127.0.0.1",
		Statuses: []int{401}, WindowSeconds: 60, Threshold: 1, CooldownSeconds: 60, TimeoutSeconds: 10,
	}}, refreshFn)
	tr.SetAuthSessions(set)

	stale := http.Header{"Cookie": {"sid=old; theme=dark"}}
	resp, _ := sendThrough(t, tr, proxyURL, http.MethodGet, target.URL+"/me", "", stale)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("first status = %d, want 401", resp.StatusCode)
	}
	select {
	case <-refreshed:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh was not triggered by the proxy 401")
	}
	waitAuthRefreshed(t, set, 7)

	resp, _ = sendThrough(t, tr, proxyURL, http.MethodGet, target.URL+"/me", "", stale)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second status = %d, want 200", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Fatalf("target saw %d requests, want 2", len(seen))
	}
	if !strings.Contains(seen[1], "sid=new") || !strings.Contains(seen[1], "theme=dark") {
		t.Fatalf("target cookie on second request = %q, want fresh sid and preserved theme", seen[1])
	}
}

func TestNormalizeAuthCreds(t *testing.T) {
	got, err := NormalizeAuthCreds(AuthCreds{
		Headers: map[string]string{"cookie": "a=1; b=2", "x-csrf-token": "tok", "authorization": "Bearer x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Cookies["a"] != "1" || got.Cookies["b"] != "2" || got.Cookies["Cookie"] != "" {
		t.Fatalf("cookies = %v", got.Cookies)
	}
	if got.Headers["X-Csrf-Token"] != "tok" || got.Headers["Authorization"] != "Bearer x" {
		t.Fatalf("headers = %v", got.Headers)
	}
	if _, err := NormalizeAuthCreds(AuthCreds{Headers: map[string]string{"Host": "evil"}}); err == nil {
		t.Fatal("Host header must be refused")
	}
	if _, err := NormalizeAuthCreds(AuthCreds{Headers: map[string]string{"X-A": "bad\r\nline"}}); err == nil {
		t.Fatal("CRLF header value must be refused")
	}
	if _, err := NormalizeAuthCreds(AuthCreds{}); err == nil {
		t.Fatal("empty credentials must be refused")
	}
}

func TestAuthHostMatch(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"api.example.com", "api.example.com", true},
		{"API.Example.com", "api.example.com", true},
		{"*.example.com", "app.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "notexample.com", false},
		{"example.com", "app.example.com", false},
	}
	for _, c := range cases {
		if got := authHostMatch(c.pattern, c.host); got != c.want {
			t.Errorf("authHostMatch(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}
