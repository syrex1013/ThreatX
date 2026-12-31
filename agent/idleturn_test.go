package agent

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

func assistantThinking(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockThinking, Thinking: text, Signature: "sig"},
	}}
}

func TestIsThinkingOnlyTurn(t *testing.T) {
	toolUse := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockThinking, Thinking: "scan ports first"},
		{Type: llm.BlockToolUse, ID: "t1", Name: "run_nuclei"},
	}}
	cases := []struct {
		name string
		msgs []llm.Message
		want bool
	}{
		{"thinking only", []llm.Message{llm.UserText("start"), assistantThinking("thinking")}, true},
		{"thinking+tool", []llm.Message{llm.UserText("start"), toolUse}, false},
		{"thinking+text", []llm.Message{assistantThinking("thinking"), {
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "x"}, llm.TextBlock("conclusion")},
		}}, false},
		{"whitespace text", []llm.Message{{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "x"}, llm.TextBlock("  \n ")},
		}}, true},
		{"empty assistant", []llm.Message{{Role: llm.RoleAssistant}}, true},
		{"tool result after tool", []llm.Message{toolUse, {
			Role:    llm.RoleUser,
			Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "t1"}},
		}}, false},
		{"no assistant", []llm.Message{llm.UserText("start")}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := IsThinkingOnlyTurn(c.msgs); got != c.want {
				t.Fatalf("IsThinkingOnlyTurn = %v, want %v", got, c.want)
			}
		})
	}
}

func TestNudgeIdleTurnCap(t *testing.T) {
	empty := []llm.Message{assistantThinking("plan")}
	nudges := &atomic.Int64{}
	for i := 1; i <= DefaultIdleTurnNudges; i++ {
		want := IdleTurnNudge
		if i == DefaultIdleTurnNudges {
			want = idleTurnWrapupNudge
		}
		got := NudgeIdleTurn(context.Background(), empty, nudges, DefaultIdleTurnNudges, "test")
		if len(got) != 1 || got[0] != want {
			t.Fatalf("nudge %d = %v", i, got)
		}
	}
	if got := NudgeIdleTurn(context.Background(), empty, nudges, DefaultIdleTurnNudges, "test"); got != nil {
		t.Fatalf("nudge past cap = %v", got)
	}
}

func TestIdleIncomplete(t *testing.T) {
	if !IdleIncomplete(harness.ReasonCompleted, "", "end_turn", WriteCounts{}) {
		t.Fatal("empty completed run with no writes should be incomplete")
	}
	if IdleIncomplete(harness.ReasonCompleted, "done", "end_turn", WriteCounts{}) {
		t.Fatal("a written conclusion is complete")
	}
	if IdleIncomplete(harness.ReasonCompleted, "", "end_turn", WriteCounts{Facts: 1}) {
		t.Fatal("persisted facts count as progress")
	}
	if IdleIncomplete(harness.ReasonCompleted, "", "refusal", WriteCounts{}) {
		t.Fatal("a refusal is not an idle turn")
	}
}

func TestIdleTurnHooksContinueConsecutiveThinking(t *testing.T) {
	var calls atomic.Int64
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		calls.Add(1)
		for _, event := range []llm.StreamEvent{
			{Type: llm.SEThinkingDelta, Text: "still planning"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		} {
			if !yield(event, nil) {
				return
			}
		}
	}}
	_, reason, err := captureRun(context.Background(), agentcore.Options{
		Provider: provider,
		Hooks:    WrapIdleTurnHooks(nil, DefaultIdleTurnNudges, "test"),
	}, "start", nil)
	if err != nil {
		t.Fatal(err)
	}
	if reason != harness.ReasonCompleted {
		t.Fatalf("reason = %s, want completed", reason)
	}
	// First thinking turn, two nudged retries, then the cap lets the run finish.
	if got := calls.Load(); got != int64(DefaultIdleTurnNudges+1) {
		t.Fatalf("model calls = %d, want %d", got, DefaultIdleTurnNudges+1)
	}
}

type promptCaptureHooks struct {
	started int
	prompt  string
}

func (h *promptCaptureHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (h *promptCaptureHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (h *promptCaptureHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}
func (h *promptCaptureHooks) FireSessionStart(context.Context) { h.started++ }
func (h *promptCaptureHooks) FireUserPromptSubmit(_ context.Context, prompt string) string {
	h.prompt = prompt
	return "injected"
}

func TestIdleTurnHooksForwardPromptLifecycle(t *testing.T) {
	inner := &promptCaptureHooks{}
	h := WrapIdleTurnHooks(inner, DefaultIdleTurnNudges, "test")
	firer, ok := h.(interface {
		FireSessionStart(context.Context)
		FireUserPromptSubmit(context.Context, string) string
	})
	if !ok {
		t.Fatal("idle-turn wrapper must keep session and prompt hooks")
	}
	firer.FireSessionStart(context.Background())
	if inner.started != 1 {
		t.Fatalf("session start forwards = %d, want 1", inner.started)
	}
	if got := firer.FireUserPromptSubmit(context.Background(), "go"); got != "injected" || inner.prompt != "go" {
		t.Fatalf("prompt submit = %q prompt=%q", got, inner.prompt)
	}
}
