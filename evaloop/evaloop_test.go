package evaloop

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestClassifyChallenge(t *testing.T) {
	cases := []struct {
		status int
		hdr    http.Header
		body   string
		want   bool
	}{
		{429, http.Header{}, "", true},
		{403, http.Header{"Cf-Mitigated": {"challenge"}}, "x", true},
		{403, http.Header{}, "Just a moment...", true},
		{200, http.Header{}, "<title>Just a moment...</title>", true},
		{403, http.Header{}, "ordinary forbidden error", false},
		{200, http.Header{}, "hello world", false},
	}
	for _, c := range cases {
		got, _ := ClassifyChallenge(c.status, c.hdr, c.body)
		if got != c.want {
			t.Errorf("ClassifyChallenge(%d,%q)=%v want %v", c.status, c.body, got, c.want)
		}
	}
}

func TestAdaptiveRotationAndWinnerCache(t *testing.T) {
	tr := NewTracker()
	var calls []string
	fetcher := func(ctx context.Context, profile string, req Request) (Response, error) {
		calls = append(calls, profile)
		switch profile {
		case "chrome131":
			return Response{Status: 403, Body: "Just a moment... cf-chl"}, nil
		case "chrome124":
			return Response{Status: 429, Headers: map[string][]string{"Retry-After": {"0"}}, Body: "rate limit exceeded"}, nil
		default:
			return Response{Status: 200, Body: "ok from " + profile}, nil
		}
	}
	res := tr.Run(context.Background(), fetcher, Request{URL: "https://target.test/api", BaseDelayMS: 1})
	if res.Error != "" || res.Status != 200 || res.Exhausted {
		t.Fatalf("result = %+v", res)
	}
	if res.Profile != "safari18_0" || len(res.Attempts) != 3 || !res.Attempts[0].Challenge || !res.Attempts[1].Challenge {
		t.Fatalf("unexpected attempts: %+v profile=%q", res.Attempts, res.Profile)
	}
	if tr.BestFor("target.test") != "safari18_0" {
		t.Fatalf("winner not cached: %q", tr.BestFor("target.test"))
	}
	// Second request must try the cached winner first.
	calls = nil
	res2 := tr.Run(context.Background(), fetcher, Request{URL: "https://target.test/next", BaseDelayMS: 1})
	if res2.Profile != "safari18_0" || len(res2.Attempts) != 1 || calls[0] != "safari18_0" {
		t.Fatalf("winner not prioritized: %+v calls=%v", res2, calls)
	}
	stats := tr.Stats()
	if stats["target.test"]["chrome131"].Challenges != 1 || stats["target.test"]["safari18_0"].Successes != 2 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestExhaustion(t *testing.T) {
	tr := NewTracker()
	res := tr.Run(context.Background(), func(ctx context.Context, p string, r Request) (Response, error) {
		return Response{Status: 403, Body: "Access denied"}, nil
	}, Request{URL: "https://blocked.test/", MaxAttempts: 2, BaseDelayMS: 1})
	if !res.Exhausted || len(res.Attempts) != 2 || !strings.Contains(res.Error, "exhausted") {
		t.Fatalf("result = %+v", res)
	}
	_ = time.Second
}
