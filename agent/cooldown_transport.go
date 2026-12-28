package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// cooldownTransport pauses scope-gated probe traffic while the task is under a
// WAF ban cooldown and feeds challenge responses back into the cooldown guard.
// It fails closed (returns an error) if the cooldown is still active beyond the
// bounded wait, so the worker gets a clear "paused" message instead of hammering.
type cooldownTransport struct {
	base   http.RoundTripper
	taskID int64
}

func (c *cooldownTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if c.taskID <= 0 {
		return c.base.RoundTrip(req)
	}
	host := req.URL.Hostname()
	if host == "" {
		host = req.URL.Host
	}
	g := credMatrixGuard(c.taskID)
	if blocked, until, _ := g.Check(c.taskID, host); blocked {
		wait := time.Until(until)
		if wait > 3*time.Second {
			wait = 3 * time.Second
		}
		if wait > 0 {
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-time.After(wait):
			}
		}
		if blocked2, until2, reason2 := g.Check(c.taskID, host); blocked2 {
			return nil, errors.New("target paused by " + reason2 + " cooldown until " + until2.UTC().Format(time.RFC3339))
		}
	}
	resp, err := c.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	// Peek at a bounded prefix for WAF detection while preserving the full
	// response stream for the caller (no truncation, no unbounded memory use).
	sampleBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	resp.Body = &prefixReadCloser{
		Reader: io.MultiReader(bytes.NewReader(sampleBytes), resp.Body),
		closer: resp.Body,
	}
	sample := string(sampleBytes)
	if resp.StatusCode == 403 || resp.StatusCode == 429 || looksLikeWAFChallenge(sample) {
		g.RecordWAF(c.taskID, host, resp.StatusCode, sample)
	}
	if strings.Contains(strings.ToLower(req.URL.Path), "login") || strings.Contains(strings.ToLower(req.URL.Path), "signin") {
		g.RecordLogin(c.taskID, host, resp.StatusCode < 400, resp.StatusCode, sample)
	}
	return resp, nil
}

func looksLikeWAFChallenge(body string) bool {
	low := strings.ToLower(body)
	for _, m := range []string{"cf-chl", "attention required", "access denied", "captcha", "just a moment", "request blocked"} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

// withCooldown wraps a client transport so probe tools share the task's WAF
// ban and login-lockout pause behaviour.
func withCooldown(client *http.Client, taskID int64) *http.Client {
	if client == nil || taskID <= 0 {
		return client
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	cp := *client
	cp.Transport = &cooldownTransport{base: base, taskID: taskID}
	return &cp
}

// cooldownBlockedHost reports whether a host is currently paused for a task.
func cooldownBlockedHost(ctx context.Context, taskID int64, rawURL string) (bool, string) {
	if taskID <= 0 {
		return false, ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, ""
	}
	blocked, until, reason := credMatrixGuard(taskID).Check(taskID, u.Hostname())
	if ctx.Err() != nil {
		return true, ctx.Err().Error()
	}
	if blocked {
		return true, reason + " until " + until.UTC().Format(time.RFC3339)
	}
	return false, ""
}

// prefixReadCloser prepends the already-peeked prefix bytes and closes the
// underlying body when the caller is done.
type prefixReadCloser struct {
	io.Reader
	closer io.Closer
}

func (p *prefixReadCloser) Close() error { return p.closer.Close() }
