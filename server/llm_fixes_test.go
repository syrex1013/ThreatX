package server

import (
	"errors"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestQuotaClassificationLiveMarkers(t *testing.T) {
	for _, msg := range []string{
		`HTTP status 429: {"error":"insufficient_balance"}`,
		`HTTP status 429: all_targets_skipped`,
		`HTTP status 429: five_hour_limit_reached`,
		`HTTP status 429: weekly allowance exhausted`,
		`HTTP status 429: retry_after: 60`,
		`HTTP status 429: {"retry-after":"120"}`,
		`HTTP status 402: {"error":"no active plan"}`,
		`HTTP status 429: {"error":"insufficient_quota"}`,
	} {
		if !isQuotaError(errors.New(msg)) {
			t.Errorf("expected quota/lockout classification for %q", msg)
		}
		if isRetryableStreamError(errors.New(msg)) {
			t.Errorf("must not retry lockout error %q", msg)
		}
	}
	// A short transient retry_after remains retryable.
	short := errors.New(`HTTP status 429: retry_after: 2`)
	if isQuotaError(short) || !isRetryableStreamError(short) {
		t.Fatal("short retry_after must stay retryable")
	}
	// Status 402 is never retryable.
	if isRetryableStreamError(errors.New("HTTP status 402 Payment Required")) {
		t.Fatal("402 must not be retried")
	}
	// A 429 the quota classifier declines (explicit rate-limit markers) but that
	// advertises retry_after > 10s is a lockout: fail over, don't burn retries.
	lockout := errors.New(`HTTP status 429: {"error":{"message":"quota metric rate limit","retry_after":60}}`)
	if isRetryableStreamError(lockout) {
		t.Fatal("429 with retry_after > 10s must not be retried")
	}
}

func TestNormalizeMessageRolesMergesConsecutiveAndDropsOrphans(t *testing.T) {
	in := []llm.Message{
		{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("one")}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("two")}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "orphan"}}},
	}
	got := normalizeMessageRoles(in)
	if len(got) != 1 || got[0].Role != llm.RoleUser {
		t.Fatalf("got %+v, want one merged user message", got)
	}
	if len(got[0].Content) != 2 || got[0].Content[0].Text != "one" || got[0].Content[1].Text != "two" {
		t.Fatalf("merged content = %+v", got[0].Content)
	}
}
