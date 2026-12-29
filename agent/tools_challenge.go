package agent

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// ChallengeReplayRequest is one request the cleared browser page performs with
// its own session cookies (fetch(..., credentials:'include')).
type ChallengeReplayRequest struct {
	URL     string            `json:"url"`
	Method  string            `json:"method,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	MaxBody int               `json:"max_body,omitempty"`
}

// ChallengeCookie is one cookie read from the challenge browser context.
type ChallengeCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain,omitempty"`
	Path     string  `json:"path,omitempty"`
	Secure   bool    `json:"secure,omitempty"`
	HTTPOnly bool    `json:"http_only,omitempty"`
	SameSite string  `json:"same_site,omitempty"`
	Expires  float64 `json:"expires,omitempty"`
}

// ChallengeReplayResult is the outcome of one in-page replay request.
type ChallengeReplayResult struct {
	URL       string            `json:"url"`
	FinalURL  string            `json:"final_url,omitempty"`
	Status    int               `json:"status,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      string            `json:"body,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
	Error     string            `json:"error,omitempty"`
}

// ChallengeSolveRequest asks the server-hosted headless Chromium to navigate to
// URL, wait for a JavaScript/bot challenge to clear, and return the resulting
// session cookies and User-Agent (optionally replaying API requests in that
// cleared page).
type ChallengeSolveRequest struct {
	URL         string                   `json:"url"`
	WaitSeconds int                      `json:"wait_seconds,omitempty"`
	UserAgent   string                   `json:"user_agent,omitempty"`
	ProxyURL    string                   `json:"-"`
	Timeout     time.Duration            `json:"-"`
	Replays     []ChallengeReplayRequest `json:"replays,omitempty"`
}

// ChallengeSolveResult is what challenge_solve returns to the agent.
type ChallengeSolveResult struct {
	Solved            bool                    `json:"solved"`
	ChallengeDetected bool                    `json:"challenge_detected"`
	ChallengeKind     string                  `json:"challenge_kind,omitempty"`
	Status            int                     `json:"status,omitempty"`
	URL               string                  `json:"url"`
	FinalURL          string                  `json:"final_url,omitempty"`
	Title             string                  `json:"title,omitempty"`
	UserAgent         string                  `json:"user_agent,omitempty"`
	Cookies           []ChallengeCookie       `json:"cookies,omitempty"`
	CookieHeader      string                  `json:"cookie_header,omitempty"`
	CFClarance        string                  `json:"cf_clearance,omitempty"`
	Replays           []ChallengeReplayResult `json:"replays,omitempty"`
	ElapsedMS         int64                   `json:"elapsed_ms"`
	Note              string                  `json:"note,omitempty"`
}

// SetChallengeSolver wires the server's headless-browser challenge solver.
func (t *ToolSet) SetChallengeSolver(fn func(context.Context, ChallengeSolveRequest) (*ChallengeSolveResult, error)) {
	t.solveChallenge = fn
}

func (w *Worker) SetChallengeSolver(fn func(context.Context, ChallengeSolveRequest) (*ChallengeSolveResult, error)) {
	w.solveChallenge = fn
}

func (p *Planner) SetChallengeSolver(fn func(context.Context, ChallengeSolveRequest) (*ChallengeSolveResult, error)) {
	p.solveChallenge = fn
}

func (m *MainAgent) SetChallengeSolver(fn func(context.Context, ChallengeSolveRequest) (*ChallengeSolveResult, error)) {
	m.solveChallenge = fn
}

func (t *ToolSet) challengeSolveTool() actool.CoreTool {
	return writeTool("challenge_solve",
		"Solve a JavaScript/bot challenge (Cloudflare \"Just a moment\", cf-mitigated: challenge, Turnstile/JS interstitial) by loading the URL in a real headless Camoucat anti-detect browser on the task's egress path, waiting for the challenge to clear, and returning the session cookies (including cf_clearance) and User-Agent. Camoucat spoofs full device fingerprints (navigator, screen, WebGL, fonts, timezone, WebRTC IP) and matches geoip to the proxy exit. Optionally replay API requests inside the cleared browser page (same-origin fetch with cookies) — the reliable way to call endpoints like /api/... on a challenged origin. Use this when http_impersonate or adaptive_fetch get a 403/429 challenge response, before asking the operator. The returned cookies / user_agent can also be passed to http_impersonate (`cookies`, `headers.User-Agent`) for follow-up requests.",
		obj(map[string]any{
			"url":          str("http(s) page URL to open and pass the challenge (must be in task scope)"),
			"wait_seconds": intp("max seconds to wait for the challenge to clear (default 45, cap 180)"),
			"user_agent":   str("optional User-Agent override for the headless browser"),
			"replays": map[string]any{
				"type":        "array",
				"description": "optional requests to execute inside the cleared browser page after the challenge passes: [{url, method, headers, body, max_body}]; relative URLs resolve against the final page URL",
				"items":       map[string]any{"type": "object"},
			},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL         string                   `json:"url"`
				WaitSeconds int                      `json:"wait_seconds"`
				UserAgent   string                   `json:"user_agent"`
				Replays     []ChallengeReplayRequest `json:"replays"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			rawURL := strings.TrimSpace(a.URL)
			if rawURL == "" {
				return actool.Errorf("url is required"), nil
			}
			u, err := url.Parse(rawURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return actool.Errorf("url must be http(s)"), nil
			}
			if t.solveChallenge == nil {
				return actool.Errorf("challenge_solve is unavailable in this context: the server headless-browser solver is not wired"), nil
			}
			wait := a.WaitSeconds
			if wait <= 0 {
				wait = 45
			}
			if wait > 180 {
				wait = 180
			}
			if len(a.Replays) > 10 {
				a.Replays = a.Replays[:10]
			}
			gp, err := t.ephemeralGate(ctx, "challenge_solve")
			if err != nil {
				return actool.Errorf("egress gate: " + err.Error()), nil
			}
			defer gp.Close()
			res, err := t.solveChallenge(ctx, ChallengeSolveRequest{
				URL:         rawURL,
				WaitSeconds: wait,
				UserAgent:   strings.TrimSpace(a.UserAgent),
				ProxyURL:    gp.URL(),
				Timeout:     time.Duration(wait+120) * time.Second,
				Replays:     a.Replays,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}
