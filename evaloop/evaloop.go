// Package evaloop implements adaptive WAF evasion: challenge classification,
// browser-fingerprint rotation (curl_cffi profiles), pacing/backoff and per-host
// winner tracking.
package evaloop

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultProfiles is the browser impersonation rotation order.
var DefaultProfiles = []string{"chrome131", "chrome124", "safari18_0", "firefox133", "edge101"}

// Request is one adaptive fetch request.
type Request struct {
	URL         string            `json:"url"`
	Method      string            `json:"method,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body,omitempty"`
	Profiles    []string          `json:"profiles,omitempty"`
	MaxAttempts int               `json:"max_attempts,omitempty"`
	BaseDelayMS int               `json:"base_delay_ms,omitempty"`
}

// Response is one fetched response.
type Response struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    string              `json:"body,omitempty"`
	Profile string              `json:"profile,omitempty"`
}

// Attempt records one try.
type Attempt struct {
	Profile    string `json:"profile"`
	Status     int    `json:"status"`
	Challenge  bool   `json:"challenge"`
	Reason     string `json:"reason,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	DelayMS    int    `json:"delay_ms,omitempty"`
}

// Result is the adaptive fetch outcome.
type Result struct {
	URL       string              `json:"url"`
	Status    int                 `json:"status"`
	Profile   string              `json:"profile,omitempty"`
	Attempts  []Attempt           `json:"attempts"`
	Body      string              `json:"body,omitempty"`
	Headers   map[string][]string `json:"headers,omitempty"`
	Exhausted bool                `json:"exhausted,omitempty"`
	Error     string              `json:"error,omitempty"`
}

// Fetcher performs one request with a specific impersonation profile.
type Fetcher func(ctx context.Context, profile string, req Request) (Response, error)

// ProfileStat is per-profile success telemetry.
type ProfileStat struct {
	Attempts   int   `json:"attempts"`
	Successes  int   `json:"successes"`
	Challenges int   `json:"challenges"`
	Errors     int   `json:"errors"`
	TotalMS    int64 `json:"total_ms"`
}

// Tracker keeps per-host/per-profile success stats and winning profiles.
type Tracker struct {
	mu      sync.Mutex
	stats   map[string]map[string]*ProfileStat // host -> profile -> stat
	winners map[string]string
}

// NewTracker creates an empty tracker.
func NewTracker() *Tracker {
	return &Tracker{stats: map[string]map[string]*ProfileStat{}, winners: map[string]string{}}
}

// Default is the process-wide tracker used by agent tools and APIs.
var Default = NewTracker()

// BestFor returns the cached winning profile for host, if any.
func (t *Tracker) BestFor(host string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.winners[strings.ToLower(host)]
}

// Stats returns a copy of all profile stats.
func (t *Tracker) Stats() map[string]map[string]ProfileStat {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]map[string]ProfileStat{}
	for host, profiles := range t.stats {
		out[host] = map[string]ProfileStat{}
		for p, st := range profiles {
			out[host][p] = *st
		}
	}
	return out
}

func (t *Tracker) record(host, profile string, challenge, ok bool, dur time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stats[host] == nil {
		t.stats[host] = map[string]*ProfileStat{}
	}
	st := t.stats[host][profile]
	if st == nil {
		st = &ProfileStat{}
		t.stats[host][profile] = st
	}
	st.Attempts++
	st.TotalMS += dur.Milliseconds()
	if challenge {
		st.Challenges++
	}
	if ok {
		st.Successes++
	} else if !challenge {
		st.Errors++
	}
}

// ClassifyChallenge detects WAF/bot/rate-limit responses.
func ClassifyChallenge(status int, headers http.Header, body string) (bool, string) {
	low := strings.ToLower(body)
	if status == http.StatusTooManyRequests {
		return true, "HTTP 429 rate limit"
	}
	if headers != nil {
		if headers.Get("CF-Mitigated") != "" {
			return true, "Cloudflare mitigation (" + headers.Get("CF-Mitigated") + ")"
		}
		if strings.EqualFold(headers.Get("X-RateLimit-Remaining"), "0") && status >= 400 {
			return true, "rate-limit headers exhausted"
		}
		if headers.Get("Retry-After") != "" && status >= 400 {
			return true, "Retry-After with HTTP " + fmt.Sprint(status)
		}
	}
	if status == 403 || status == 429 || status == 503 {
		for _, needle := range []string{"just a moment", "checking if the site connection is secure", "cf-chl", "attention required", "access denied", "captcha", "verify you are human", "datadome", "request blocked", "bot protection", "rate limit exceeded", "too many requests"} {
			if strings.Contains(low, needle) {
				return true, "WAF/bot challenge content: " + needle
			}
		}
	}
	if status == 200 {
		for _, needle := range []string{"just a moment", "cf-chl-bypass", "challenge-platform", "verify you are human", "checking your browser"} {
			if strings.Contains(low, needle) {
				return true, "interstitial challenge page: " + needle
			}
		}
	}
	return false, ""
}

// Run executes the adaptive loop. It tries the cached winner for the host
// first, then rotates profiles, backs off exponentially (honouring Retry-After
// where available), records stats and remembers the winning profile per host.
func (t *Tracker) Run(ctx context.Context, fetcher Fetcher, req Request) Result {
	res := Result{URL: req.URL}
	if fetcher == nil {
		res.Error = "no fetcher"
		return res
	}
	if strings.TrimSpace(req.URL) == "" {
		res.Error = "url is required"
		return res
	}
	u, err := url.Parse(req.URL)
	if err != nil || u.Host == "" {
		res.Error = "invalid url"
		return res
	}
	host := strings.ToLower(u.Host)
	profiles := append([]string(nil), req.Profiles...)
	if len(profiles) == 0 {
		profiles = DefaultProfiles
	}
	if best := t.BestFor(host); best != "" {
		ordered := []string{best}
		for _, p := range profiles {
			if p != best {
				ordered = append(ordered, p)
			}
		}
		profiles = ordered
	}
	maxAttempts := req.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = len(profiles)
	}
	if maxAttempts > len(profiles) {
		maxAttempts = len(profiles)
	}
	if maxAttempts > 8 {
		maxAttempts = 8
	}
	base := time.Duration(req.BaseDelayMS) * time.Millisecond
	if base <= 0 {
		base = 250 * time.Millisecond
	}
	for i := 0; i < maxAttempts; i++ {
		if ctx.Err() != nil {
			res.Error = ctx.Err().Error()
			break
		}
		profile := profiles[i]
		start := time.Now()
		resp, err := fetcher(ctx, profile, req)
		dur := time.Since(start)
		att := Attempt{Profile: profile, Status: resp.Status, DurationMS: dur.Milliseconds()}
		if err != nil {
			att.Error = err.Error()
			t.record(host, profile, false, false, dur)
			res.Attempts = append(res.Attempts, att)
			continue
		}
		challenge, reason := ClassifyChallenge(resp.Status, mapHeader(resp.Headers), resp.Body)
		att.Status = resp.Status
		att.Challenge = challenge
		att.Reason = reason
		t.record(host, profile, challenge, !challenge, dur)
		res.Attempts = append(res.Attempts, att)
		if !challenge {
			t.mu.Lock()
			t.winners[host] = profile
			t.mu.Unlock()
			res.Status = resp.Status
			res.Profile = profile
			res.Body = resp.Body
			res.Headers = resp.Headers
			return res
		}
		// backoff before next attempt; honour Retry-After up to 30s
		delay := base << i
		if ra := retryAfter(resp.Headers); ra > 0 {
			delay = ra
		}
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
		if i < maxAttempts-1 {
			res.Attempts[len(res.Attempts)-1].DelayMS = int(delay.Milliseconds())
			select {
			case <-ctx.Done():
				res.Error = ctx.Err().Error()
				return res
			case <-time.After(delay):
			}
		}
	}
	res.Exhausted = true
	if res.Error == "" {
		res.Error = errors.New("evasion attempts exhausted without a clean response").Error()
	}
	return res
}

func mapHeader(h map[string][]string) http.Header {
	out := http.Header{}
	for k, vs := range h {
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	return out
}

func retryAfter(h map[string][]string) time.Duration {
	for k, vs := range h {
		if strings.EqualFold(k, "Retry-After") && len(vs) > 0 {
			s := strings.TrimSpace(vs[0])
			// Numeric delay-seconds form.
			var secs int
			if _, err := fmt.Sscanf(s, "%d", &secs); err == nil && secs >= 0 {
				return time.Duration(secs) * time.Second
			}
		}
	}
	return 0
}

// SortedProfiles returns deterministic profile names from tracker stats.
func SortedProfiles(stats map[string]map[string]ProfileStat) []string {
	var out []string
	for _, ps := range stats {
		for p := range ps {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
