// Package jepa is a loopback-only, opt-in, answer-only client for a local
// JEPA-style world-model sidecar. It sends redacted state snapshots and returns
// advisory hints that callers must treat as untrusted suggestions: no scope,
// authorization, C2 or execution decision may depend solely on its output.
package jepa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultEndpoint is the loopback default for cmd/threatx-jepa.
	DefaultEndpoint = "http://127.0.0.1:8765"
	// DefaultTimeout bounds every JEPA request; advisory only, never blocking.
	DefaultTimeout = 2 * time.Second
	// maxResponseBytes caps how much untrusted response we read.
	maxResponseBytes = 256 << 10
	// maxHints bounds the returned advisory list.
	maxHints = 12
)

var (
	// ErrDisabled is returned when JEPA is not explicitly opted in.
	ErrDisabled = errors.New("jepa: client disabled (opt-in required)")
	// ErrNonLoopback is returned when an endpoint does not point to loopback.
	ErrNonLoopback = errors.New("jepa: endpoint must be loopback-bound")
)

// Snapshot is the redacted task state sent to the local model.
type Snapshot struct {
	TaskID       int64    `json:"task_id,omitempty"`
	Worker       string   `json:"worker,omitempty"`
	Goal         string   `json:"goal,omitempty"`
	Description  string   `json:"description,omitempty"`
	Intent       string   `json:"intent,omitempty"`
	Question     string   `json:"question,omitempty"`
	Hosts        []string `json:"hosts,omitempty"`
	Facts        []string `json:"facts,omitempty"`
	FailedAngles []string `json:"failed_angles,omitempty"`
}

// Hint is one advisory suggestion from the model. AdvisoryOnly is always true.
type Hint struct {
	Kind         string  `json:"kind,omitempty"`
	Text         string  `json:"text"`
	Target       string  `json:"target,omitempty"`
	Confidence   float64 `json:"confidence,omitempty"`
	AdvisoryOnly bool    `json:"advisory_only"`
}

// Prediction is the model response with version metadata.
type Prediction struct {
	ModelVersion string `json:"model_version"`
	Hints        []Hint `json:"hints"`
}

// Client talks to a loopback JEPA HTTP server.
type Client struct {
	endpoint string
	http     *http.Client
}

// IsLoopbackHost reports whether host is localhost or a loopback IP literal.
func IsLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateEndpoint parses raw and requires a loopback host.
func ValidateEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNonLoopback, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: scheme must be http or https", ErrNonLoopback)
	}
	if !IsLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("%w: %q is not loopback", ErrNonLoopback, u.Hostname())
	}
	return u, nil
}

// NewClient builds a client for a loopback endpoint. timeout<=0 uses DefaultTimeout.
func NewClient(endpoint string, timeout time.Duration) (*Client, error) {
	u, err := ValidateEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	endpoint = strings.TrimRight(u.String(), "/")
	transport := &http.Transport{
		Proxy:                 nil, // never route loopback through an env proxy
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	c := &Client{
		endpoint: endpoint,
		http: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > 3 {
					return errors.New("jepa: too many redirects")
				}
				if !IsLoopbackHost(req.URL.Hostname()) {
					return fmt.Errorf("%w: redirect to %q", ErrNonLoopback, req.URL.Hostname())
				}
				return nil
			},
		},
	}
	return c, nil
}

// FromEnv builds an opt-in client. JEPA is disabled unless THREATX_JEPA_ENABLED
// is explicitly truthy (or THREATX_JEPA=1). THREATX_JEPA_URL selects the endpoint;
// empty uses DefaultEndpoint.
func FromEnv() (*Client, bool) {
	if !envEnabled() {
		return nil, false
	}
	endpoint := strings.TrimSpace(os.Getenv("THREATX_JEPA_URL"))
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	timeout := DefaultTimeout
	if raw := strings.TrimSpace(os.Getenv("THREATX_JEPA_TIMEOUT_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms > 0 && ms <= 30000 {
			timeout = time.Duration(ms) * time.Millisecond
		}
	}
	c, err := NewClient(endpoint, timeout)
	if err != nil {
		return nil, false
	}
	return c, true
}

// Endpoint returns the validated loopback endpoint.
func (c *Client) Endpoint() string {
	if c == nil {
		return ""
	}
	return c.endpoint
}

// Predict sends a redacted snapshot and returns advisory hints. Responses are
// untrusted input: size-limited, hint-capped and stamped AdvisoryOnly.
func (c *Client) Predict(ctx context.Context, snap Snapshot) (*Prediction, error) {
	if c == nil {
		return nil, ErrDisabled
	}
	if ctx == nil {
		ctx = context.Background()
	}
	redacted := RedactSnapshot(snap)
	body, err := json.Marshal(map[string]any{"snapshot": redacted, "client": "threatx"})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/predict", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("jepa: endpoint returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxResponseBytes {
		return nil, errors.New("jepa: response too large")
	}
	var out Prediction
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("jepa: decode response: %w", err)
	}
	if strings.TrimSpace(out.ModelVersion) == "" {
		out.ModelVersion = "unknown"
	}
	if len(out.Hints) > maxHints {
		out.Hints = out.Hints[:maxHints]
	}
	for i := range out.Hints {
		out.Hints[i].AdvisoryOnly = true
		if len([]rune(out.Hints[i].Text)) > 500 {
			out.Hints[i].Text = string([]rune(out.Hints[i].Text)[:500]) + "…"
		}
		if out.Hints[i].Confidence < 0 || out.Hints[i].Confidence > 1 {
			out.Hints[i].Confidence = 0
		}
	}
	return &out, nil
}

// RedactSnapshot returns a copy with credentials, tokens and secrets removed
// from every string field before it leaves THREATX.
func RedactSnapshot(snap Snapshot) Snapshot {
	out := snap
	out.Goal = RedactText(snap.Goal)
	out.Description = RedactText(snap.Description)
	out.Intent = RedactText(snap.Intent)
	out.Question = RedactText(snap.Question)
	out.Facts = redactSlice(snap.Facts)
	out.FailedAngles = redactSlice(snap.FailedAngles)
	out.Hosts = append([]string(nil), snap.Hosts...)
	for i := range out.Hosts {
		out.Hosts[i] = RedactText(out.Hosts[i])
	}
	return out
}

func redactSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = RedactText(s)
	}
	return out
}

var (
	urlUserInfoRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@`)
	kvSecretRe    = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|cookie|authorization|session[_-]?id)\s*[:=]\s*("([^"]*)"|'([^']*)'|[^\s,;}&]+)`)
	bearerRe      = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	authHeaderRe  = regexp.MustCompile(`(?i)\bAuthorization\s*:\s*[^\r\n]+`)
)

// RedactText removes common secret shapes from free text.
func RedactText(s string) string {
	if s == "" {
		return s
	}
	out := urlUserInfoRe.ReplaceAllString(s, `${1}[redacted]@`)
	out = authHeaderRe.ReplaceAllString(out, "Authorization: [redacted]")
	out = bearerRe.ReplaceAllString(out, "Bearer [redacted]")
	out = kvSecretRe.ReplaceAllString(out, `${1}=[redacted]`)
	return out
}

func envEnabled() bool {
	for _, key := range []string{"THREATX_JEPA_ENABLED", "THREATX_JEPA"} {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
		case "1", "true", "on", "yes":
			return true
		case "0", "false", "off", "no":
			return false
		}
	}
	return false
}
