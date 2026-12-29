package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestChallengeSolveToolWiring(t *testing.T) {
	ts := NewToolSet(nil, "")
	var got ChallengeSolveRequest
	ts.SetChallengeSolver(func(_ context.Context, req ChallengeSolveRequest) (*ChallengeSolveResult, error) {
		got = req
		return &ChallengeSolveResult{
			Solved:       true,
			CFClarance:   "cf-ok",
			CookieHeader: "cf_clearance=cf-ok",
			UserAgent:    "TestBrowser/1.0",
			Replays: []ChallengeReplayResult{
				{URL: "/api/x", Status: 200, Body: `{"ok":true}`},
			},
		}, nil
	})
	tool := ts.challengeSolveTool()
	in, _ := json.Marshal(map[string]any{
		"url":          "http://127.0.0.1:9/",
		"wait_seconds": 5,
		"replays":      []map[string]any{{"url": "/api/x"}},
	})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("challenge_solve call: err=%v result=%s", err, res.Flatten())
	}
	text := res.Flatten()
	for _, want := range []string{`"solved":true`, "cf-ok", "TestBrowser/1.0", "cf_clearance=cf-ok"} {
		if !strings.Contains(text, want) {
			t.Fatalf("output missing %q: %s", want, text)
		}
	}
	if got.URL != "http://127.0.0.1:9/" || got.WaitSeconds != 5 || len(got.Replays) != 1 {
		t.Fatalf("solver request not forwarded: %+v", got)
	}
	if strings.TrimSpace(got.ProxyURL) == "" {
		t.Fatalf("solver request missing scope/egress gate proxy: %+v", got)
	}
}

func TestChallengeSolveToolUnavailableWithoutSolver(t *testing.T) {
	ts := NewToolSet(nil, "")
	tool := ts.challengeSolveTool()
	in, _ := json.Marshal(map[string]any{"url": "http://127.0.0.1:9/"})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("call error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "unavailable") {
		t.Fatalf("expected unavailable error result, got %s", res.Flatten())
	}
}
