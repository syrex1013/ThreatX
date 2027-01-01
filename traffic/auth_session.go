package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/syrex1013/ThreatX/traffic/rewrite"
)

// Auto-refreshing auth sessions of the capture proxy.
//
// A session is an operator-defined rule for one host: the capture proxy counts
// 401/403 responses to requests that carry the session's credentials, and when
// they spike within a window it runs the operator's refresh script (Playwright
// or HTTP). The fresh cookies/headers the script returns are hot-swapped into
// subsequent requests through the proxy and into the agent probe clients.
//
// Injection is value-scoped: only a header value that is the session's current
// value or a known stale value is replaced. A request carrying another role's
// cookie (e.g. userB while the session is userA) or no cookie at all is left
// untouched, so role and unauthenticated checks keep working.

// AuthCreds is fresh session material: cookies by name and headers by canonical
// name. A "Cookie" header is normalized into Cookies.
type AuthCreds struct {
	Cookies map[string]string `json:"cookies,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// AuthSessionRule is one operator-defined auto-refreshing session.
type AuthSessionRule struct {
	ID              int64
	Name            string
	Enabled         bool
	Host            string          // exact host or *.suffix, rewrite-rule syntax
	Statuses        []int           // trigger statuses; empty = 401, 403
	WindowSeconds   int             // spike window; 0 = 60
	Threshold       int             // failures that trigger a refresh; 0 = 5
	CooldownSeconds int             // min seconds between attempts; 0 = 60
	TimeoutSeconds  int             // refresh timeout; 0 = 120
	Refresh         json.RawMessage // opaque to this package; passed to the runner
	Note            string
}

// AuthSessionState is the observable runtime state of one session (never the
// secret header values).
type AuthSessionState struct {
	CookieNames   []string `json:"cookie_names,omitempty"`
	HeaderNames   []string `json:"header_names,omitempty"`
	UpdatedAt     int64    `json:"updated_at,omitempty"`
	LastAttemptAt int64    `json:"last_attempt_at,omitempty"`
	LastError     string   `json:"last_error,omitempty"`
	Triggers      int64    `json:"triggers"`
	Refreshes     int64    `json:"refreshes"`
	Failures      int64    `json:"failures"`
	InFlight      bool     `json:"in_flight"`
}

// AuthRefreshFunc runs one refresh. current is the session's previous material
// so a script can refresh an existing token/cookie.
type AuthRefreshFunc func(ctx context.Context, rule AuthSessionRule, current AuthCreds) (AuthCreds, error)

var (
	ErrAuthSessionNotFound     = errors.New("auth session not found")
	ErrAuthSessionInFlight     = errors.New("a refresh is already in flight")
	ErrAuthRefreshUnconfigured = errors.New("the refresh runner is not configured")
)

const maxStaleValues = 32

// AuthSessionSet is the immutable-config/runtime-state snapshot published to
// the proxy and the agent clients. Update swaps configs in place and keeps the
// runtime state of existing session IDs.
type AuthSessionSet struct {
	mu    sync.RWMutex
	rules []*compiledAuthSession
	byID  map[int64]*compiledAuthSession
}

// NewAuthSessionSet creates an empty set.
func NewAuthSessionSet() *AuthSessionSet {
	return &AuthSessionSet{byID: map[int64]*compiledAuthSession{}}
}

// NormalizeAuthSessionRule fills the documented defaults.
func NormalizeAuthSessionRule(r AuthSessionRule) AuthSessionRule {
	r.Host = strings.TrimSpace(r.Host)
	r.Name = strings.TrimSpace(r.Name)
	if len(r.Statuses) == 0 {
		r.Statuses = []int{401, 403}
	}
	if r.WindowSeconds == 0 {
		r.WindowSeconds = 60
	}
	if r.Threshold == 0 {
		r.Threshold = 5
	}
	if r.CooldownSeconds == 0 {
		r.CooldownSeconds = 60
	}
	if r.TimeoutSeconds == 0 {
		r.TimeoutSeconds = 120
	}
	if h, err := rewrite.ValidateHost(r.Host); err == nil {
		r.Host = h
	}
	return r
}

// ValidateAuthSessionRule reports the first reason a session cannot be saved.
func ValidateAuthSessionRule(r AuthSessionRule) error {
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("name cannot be empty")
	}
	if _, err := rewrite.ValidateHost(r.Host); err != nil {
		return err
	}
	if len(r.Statuses) == 0 || len(r.Statuses) > 20 {
		return errors.New("statuses: 1 to 20 response codes are expected")
	}
	for _, s := range r.Statuses {
		if s < 100 || s > 599 {
			return fmt.Errorf("statuses: %d is not an HTTP status code", s)
		}
	}
	if r.WindowSeconds < 1 || r.WindowSeconds > 3600 {
		return errors.New("window_seconds must be 1..3600")
	}
	if r.Threshold < 1 || r.Threshold > 1000 {
		return errors.New("threshold must be 1..1000")
	}
	if r.CooldownSeconds < 1 || r.CooldownSeconds > 86400 {
		return errors.New("cooldown_seconds must be 1..86400")
	}
	if r.TimeoutSeconds < 1 || r.TimeoutSeconds > 600 {
		return errors.New("timeout_seconds must be 1..600")
	}
	return nil
}

// NormalizeAuthCreds validates and canonicalizes refresh output: cookie names
// and values, header names (refusing hop-by-hop and framing headers) and
// values. A Cookie header is merged into Cookies.
func NormalizeAuthCreds(c AuthCreds) (AuthCreds, error) {
	out := AuthCreds{}
	for name, value := range c.Cookies {
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name == "" {
			continue
		}
		if !rewrite.ValidToken(name) {
			return AuthCreds{}, fmt.Errorf("invalid cookie name %q", name)
		}
		if err := validateCookieValue(value); err != nil {
			return AuthCreds{}, err
		}
		if out.Cookies == nil {
			out.Cookies = map[string]string{}
		}
		out.Cookies[name] = value
	}
	for name, value := range c.Headers {
		canon, err := rewrite.ValidateHeaderTarget(name)
		if err != nil {
			return AuthCreds{}, fmt.Errorf("header %q: %w", name, err)
		}
		if err := rewrite.ValidateHeaderValue(value); err != nil {
			return AuthCreds{}, fmt.Errorf("header %q: %w", canon, err)
		}
		if canon == "Cookie" {
			for _, p := range parseCookiePairs(value) {
				if p.name == "" {
					continue
				}
				if !rewrite.ValidToken(p.name) {
					return AuthCreds{}, fmt.Errorf("invalid cookie name %q", p.name)
				}
				if err := validateCookieValue(p.value); err != nil {
					return AuthCreds{}, err
				}
				if out.Cookies == nil {
					out.Cookies = map[string]string{}
				}
				out.Cookies[p.name] = p.value
			}
			continue
		}
		if out.Headers == nil {
			out.Headers = map[string]string{}
		}
		out.Headers[canon] = value
	}
	if len(out.Cookies) == 0 && len(out.Headers) == 0 {
		return AuthCreds{}, errors.New("refresh returned no cookies or headers")
	}
	return out, nil
}

func validateCookieValue(v string) error {
	if strings.ContainsAny(v, "\r\n\x00;") {
		return errors.New("cookie value contains a forbidden character (CR, LF, NUL or semicolon)")
	}
	return nil
}

type compiledAuthSession struct {
	mu        sync.Mutex
	rule      AuthSessionRule
	statuses  map[int]bool
	window    time.Duration
	threshold int
	cooldown  time.Duration
	timeout   time.Duration
	refresh   AuthRefreshFunc

	creds        AuthCreds
	staleHeaders map[string]map[string]bool // canonical header name -> stale values
	staleCookies map[string]map[string]bool // cookie name -> stale values
	hits         []time.Time
	lastAttempt  time.Time
	lastRefresh  time.Time
	lastError    string
	triggers     int64
	refreshes    int64
	failures     int64
	inFlight     bool
}

func statusSet(statuses []int) map[int]bool {
	out := make(map[int]bool, len(statuses))
	for _, s := range statuses {
		out[s] = true
	}
	return out
}

func compileAuthSession(r AuthSessionRule, refresh AuthRefreshFunc) (*compiledAuthSession, error) {
	c := &compiledAuthSession{staleHeaders: map[string]map[string]bool{}, staleCookies: map[string]map[string]bool{}}
	if err := c.update(r, refresh); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *compiledAuthSession) update(r AuthSessionRule, refresh AuthRefreshFunc) error {
	r = NormalizeAuthSessionRule(r)
	if err := ValidateAuthSessionRule(r); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rule = r
	c.statuses = statusSet(r.Statuses)
	c.window = time.Duration(r.WindowSeconds) * time.Second
	c.threshold = r.Threshold
	c.cooldown = time.Duration(r.CooldownSeconds) * time.Second
	c.timeout = time.Duration(r.TimeoutSeconds) * time.Second
	c.refresh = refresh
	return nil
}

// Update swaps the rule set and refresh runner in place, preserving the runtime
// state of sessions whose ID survives. Rules that fail validation are skipped
// (an existing session keeps its previous config).
func (s *AuthSessionSet) Update(rules []AuthSessionRule, refresh AuthRefreshFunc) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.byID
	next := make([]*compiledAuthSession, 0, len(rules))
	byID := make(map[int64]*compiledAuthSession, len(rules))
	for _, r := range rules {
		if c := old[r.ID]; c != nil {
			if err := c.update(r, refresh); err != nil {
				slog.Warn("[auth-session] rule update refused, keeping previous config", "id", r.ID, "err", err)
			}
			next = append(next, c)
			byID[r.ID] = c
			continue
		}
		c, err := compileAuthSession(r, refresh)
		if err != nil {
			slog.Warn("[auth-session] rule not loaded", "id", r.ID, "err", err)
			continue
		}
		next = append(next, c)
		byID[r.ID] = c
	}
	s.rules = next
	s.byID = byID
}

// Len reports the number of compiled sessions.
func (s *AuthSessionSet) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rules)
}

// ApplyRequest hot-swaps known stale session values in h for the host.
func (s *AuthSessionSet) ApplyRequest(host string, h http.Header) {
	if s == nil || h == nil {
		return
	}
	s.mu.RLock()
	rules := s.rules
	s.mu.RUnlock()
	for _, c := range rules {
		c.applyFor(host, h)
	}
}

func (c *compiledAuthSession) applyFor(host string, h http.Header) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.rule.Enabled || !authHostMatch(c.rule.Host, host) {
		return
	}
	if len(c.creds.Cookies) == 0 && len(c.creds.Headers) == 0 {
		return
	}
	if len(c.creds.Cookies) > 0 {
		if vals := h.Values("Cookie"); len(vals) > 0 {
			if merged, changed := c.mergeCookiesLocked(vals); changed {
				h.Set("Cookie", merged)
			}
		}
	}
	for name, fresh := range c.creds.Headers {
		vals := h.Values(name)
		if len(vals) == 0 {
			continue
		}
		swap := false
		for _, v := range vals {
			if v == fresh || c.staleHeaders[name][v] {
				swap = true
				break
			}
		}
		if swap {
			h.Set(name, fresh)
		}
	}
}

func (c *compiledAuthSession) mergeCookiesLocked(vals []string) (string, bool) {
	var pairs []cookiePair
	for _, v := range vals {
		pairs = append(pairs, parseCookiePairs(v)...)
	}
	changed := false
	for i := range pairs {
		p := &pairs[i]
		if p.name == "" {
			continue
		}
		fresh, managed := c.creds.Cookies[p.name]
		if !managed || p.value == fresh {
			continue
		}
		if c.staleCookies[p.name][p.value] {
			p.value = fresh
			changed = true
		}
	}
	if !changed {
		return "", false
	}
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		if p.name == "" {
			if p.raw != "" {
				parts = append(parts, p.raw)
			}
			continue
		}
		parts = append(parts, p.name+"="+p.value)
	}
	return strings.Join(parts, "; "), true
}

// ObserveResponse feeds one target response into the spike detector.
func (s *AuthSessionSet) ObserveResponse(host string, status int, h http.Header) {
	if s == nil {
		return
	}
	s.mu.RLock()
	rules := s.rules
	s.mu.RUnlock()
	now := time.Now()
	for _, c := range rules {
		c.observeFor(host, status, h, now)
	}
}

func (c *compiledAuthSession) observeFor(host string, status int, h http.Header, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.rule.Enabled || !c.statuses[status] || !authHostMatch(c.rule.Host, host) {
		return
	}
	if !c.carriesSessionLocked(h) {
		return
	}
	c.captureStaleLocked(h)
	cut := now.Add(-c.window)
	i := 0
	for i < len(c.hits) && !c.hits[i].After(cut) {
		i++
	}
	if i > 0 {
		c.hits = append(c.hits[:0], c.hits[i:]...)
	}
	c.hits = append(c.hits, now)
	if len(c.hits) < c.threshold || c.inFlight || c.refresh == nil {
		return
	}
	if now.Sub(c.lastAttempt) < c.cooldown {
		return
	}
	c.triggers++
	c.inFlight = true
	c.lastAttempt = now
	c.hits = nil
	go c.runRefresh()
}

func (c *compiledAuthSession) runRefresh() {
	c.mu.Lock()
	rule := c.rule
	current := cloneAuthCreds(c.creds)
	timeout := c.timeout
	refresh := c.refresh
	c.mu.Unlock()
	if refresh == nil {
		c.finishRefresh(AuthCreds{}, ErrAuthRefreshUnconfigured)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	creds, err := refresh(ctx, rule, current)
	c.finishRefresh(creds, err)
}

func (c *compiledAuthSession) finishRefresh(creds AuthCreds, err error) {
	if err == nil {
		creds, err = NormalizeAuthCreds(creds)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inFlight = false
	if err != nil {
		c.failures++
		c.lastError = truncateUTF8([]byte(err.Error()), 300)
		slog.Warn("[auth-session] refresh failed", "id", c.rule.ID, "name", c.rule.Name, "err", c.lastError)
		return
	}
	for name, old := range c.creds.Cookies {
		addStaleValue(c.staleCookies, name, old)
	}
	for name, old := range c.creds.Headers {
		addStaleValue(c.staleHeaders, name, old)
	}
	c.creds = creds
	c.refreshes++
	c.lastRefresh = time.Now()
	c.lastError = ""
	c.hits = nil
	slog.Info("[auth-session] refreshed", "id", c.rule.ID, "name", c.rule.Name, "cookies", len(creds.Cookies), "headers", len(creds.Headers))
}

// RefreshNow runs the session's refresh synchronously and applies the result.
func (s *AuthSessionSet) RefreshNow(ctx context.Context, id int64) (AuthSessionState, error) {
	if s == nil {
		return AuthSessionState{}, ErrAuthSessionNotFound
	}
	s.mu.RLock()
	c := s.byID[id]
	s.mu.RUnlock()
	if c == nil {
		return AuthSessionState{}, ErrAuthSessionNotFound
	}
	c.mu.Lock()
	if c.inFlight {
		st := c.stateLocked()
		c.mu.Unlock()
		return st, ErrAuthSessionInFlight
	}
	if c.refresh == nil {
		st := c.stateLocked()
		c.mu.Unlock()
		return st, ErrAuthRefreshUnconfigured
	}
	rule := c.rule
	current := cloneAuthCreds(c.creds)
	timeout := c.timeout
	refresh := c.refresh
	c.inFlight = true
	c.lastAttempt = time.Now()
	c.mu.Unlock()

	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	creds, err := refresh(rctx, rule, current)
	c.finishRefresh(creds, err)
	c.mu.Lock()
	st := c.stateLocked()
	c.mu.Unlock()
	return st, err
}

// State returns the runtime state of session id.
func (s *AuthSessionSet) State(id int64) (AuthSessionState, bool) {
	if s == nil {
		return AuthSessionState{}, false
	}
	s.mu.RLock()
	c := s.byID[id]
	s.mu.RUnlock()
	if c == nil {
		return AuthSessionState{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stateLocked(), true
}

func (c *compiledAuthSession) stateLocked() AuthSessionState {
	st := AuthSessionState{
		LastAttemptAt: unixOrZero(c.lastAttempt),
		UpdatedAt:     unixOrZero(c.lastRefresh),
		LastError:     c.lastError,
		Triggers:      c.triggers,
		Refreshes:     c.refreshes,
		Failures:      c.failures,
		InFlight:      c.inFlight,
	}
	for name := range c.creds.Cookies {
		st.CookieNames = append(st.CookieNames, name)
	}
	for name := range c.creds.Headers {
		st.HeaderNames = append(st.HeaderNames, name)
	}
	sort.Strings(st.CookieNames)
	sort.Strings(st.HeaderNames)
	return st
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func cloneAuthCreds(c AuthCreds) AuthCreds {
	out := AuthCreds{}
	if len(c.Cookies) > 0 {
		out.Cookies = make(map[string]string, len(c.Cookies))
		for k, v := range c.Cookies {
			out.Cookies[k] = v
		}
	}
	if len(c.Headers) > 0 {
		out.Headers = make(map[string]string, len(c.Headers))
		for k, v := range c.Headers {
			out.Headers[k] = v
		}
	}
	return out
}

func addStaleValue(m map[string]map[string]bool, name, value string) {
	if name == "" || value == "" {
		return
	}
	set := m[name]
	if set == nil {
		set = map[string]bool{}
		m[name] = set
	}
	if len(set) >= maxStaleValues {
		// Bound memory: drop the oldest entries wholesale rather than grow forever.
		set = map[string]bool{}
		m[name] = set
	}
	set[value] = true
}

func (c *compiledAuthSession) carriesSessionLocked(h http.Header) bool {
	if h == nil {
		return false
	}
	if len(c.creds.Cookies) == 0 && len(c.creds.Headers) == 0 {
		// Before the first refresh any cookie or bearer request is an
		// authenticated request of this host.
		return h.Get("Cookie") != "" || h.Get("Authorization") != ""
	}
	for _, raw := range h.Values("Cookie") {
		for _, p := range parseCookiePairs(raw) {
			if p.name == "" {
				continue
			}
			fresh, ok := c.creds.Cookies[p.name]
			if !ok {
				continue
			}
			if p.value == fresh || c.staleCookies[p.name][p.value] {
				return true
			}
		}
	}
	for name, fresh := range c.creds.Headers {
		for _, v := range h.Values(name) {
			if v == fresh || c.staleHeaders[name][v] {
				return true
			}
		}
	}
	// A session that manages no Authorization header can still observe a
	// bearer request fail; only its known values count, never any random one.
	if _, managed := c.creds.Headers["Authorization"]; !managed {
		for _, v := range h.Values("Authorization") {
			if c.staleHeaders["Authorization"][v] {
				return true
			}
		}
	}
	return false
}

func (c *compiledAuthSession) captureStaleLocked(h http.Header) {
	if h == nil {
		return
	}
	for _, raw := range h.Values("Cookie") {
		for _, p := range parseCookiePairs(raw) {
			if p.name != "" {
				if _, ok := c.staleCookies[p.name]; !ok && len(c.staleCookies) >= 128 {
					continue
				}
				addStaleValue(c.staleCookies, p.name, p.value)
			}
		}
	}
	for name, vals := range h {
		if len(vals) == 0 {
			continue
		}
		canon := http.CanonicalHeaderKey(name)
		if _, ok := c.staleHeaders[canon]; !ok && len(c.staleHeaders) >= 128 {
			continue
		}
		for _, v := range vals {
			addStaleValue(c.staleHeaders, canon, v)
		}
	}
}

type cookiePair struct {
	name  string
	value string
	raw   string
}

func parseCookiePairs(raw string) []cookiePair {
	var out []cookiePair
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.IndexByte(part, '='); i > 0 {
			out = append(out, cookiePair{
				name:  strings.TrimSpace(part[:i]),
				value: strings.TrimSpace(part[i+1:]),
			})
			continue
		}
		out = append(out, cookiePair{raw: part})
	}
	return out
}

func authHostMatch(pattern, host string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	h := strings.ToLower(strings.TrimSpace(host))
	if p == "" || h == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // keeps the leading dot
		return len(h) > len(suffix) && strings.HasSuffix(h, suffix)
	}
	return h == p
}
