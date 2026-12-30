package server

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/llmrec"
)

// stopReasonProvider ends a streamed call with the given stop reason and no
// content, the shape of a provider refusal before any output.
type stopReasonProvider struct{ stop string }

func (p stopReasonProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 41}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: p.stop}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p stopReasonProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant}, p.stop, llm.Usage{}, nil
}

// runCtxAfter returns a run context whose latest recorded model call ended with stop.
func runCtxAfter(t *testing.T, stop string) context.Context {
	t.Helper()
	ctx := agent.WithStopTracker(context.Background())
	rec := llmrec.Wrap(stopReasonProvider{stop: stop}, nil, "model", "profile", "", "", func() bool { return false })
	for _, err := range rec.Stream(ctx, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
	}
	return ctx
}

func assistantThinking(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockThinking, Thinking: text, Signature: "sig"},
	}}
}

// A provider refusal leaves an assistant turn with no text and no tools, the same
// shape as an idle turn, but rerunning it only sends the same conversation to be
// refused again.
func TestIdleTurnHooksStopDoesNotRerunProviderRefusal(t *testing.T) {
	refused := []llm.Message{llm.UserText("start"), {Role: llm.RoleAssistant}}
	for _, stop := range []string{"refusal", "content_filter"} {
		h := agent.WrapIdleTurnHooks(nil, defaultEmptyTurnNudges, "worker-1 · #1")
		prevent, blocking, _ := h.Stop(runCtxAfter(t, stop), refused)
		if prevent || blocking != nil {
			t.Fatalf("%s: refusal was rerun: prevent=%v blocking=%v", stop, prevent, blocking)
		}
	}

	h := agent.WrapIdleTurnHooks(nil, defaultEmptyTurnNudges, "worker-1 · #1")
	if _, blocking, _ := h.Stop(runCtxAfter(t, "end_turn"), refused); len(blocking) != 1 || blocking[0] != agent.IdleTurnNudge {
		t.Fatalf("idle turn after end_turn not nudged: %v", blocking)
	}
}

type fakeHooks struct {
	prevent  bool
	blocking []string
	msg      string
}

func (f fakeHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (f fakeHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (f fakeHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return f.prevent, f.blocking, f.msg
}

func TestIdleTurnHooksStopNudgesEmptyTurn(t *testing.T) {
	empty := []llm.Message{assistantThinking("I should enumerate subdomains first")}

	t.Run("empty turn injects a continue directive", func(t *testing.T) {
		h := agent.WrapIdleTurnHooks(nil, defaultEmptyTurnNudges, "worker-1 · #1")
		prevent, blocking, _ := h.Stop(context.Background(), empty)
		if prevent {
			t.Fatal("empty turn should not be hard-stopped")
		}
		if len(blocking) != 1 || blocking[0] != agent.IdleTurnNudge {
			t.Fatalf("blocking = %v, want idle-turn nudge", blocking)
		}
	})

	t.Run("does not intervene when text or tools are present", func(t *testing.T) {
		h := agent.WrapIdleTurnHooks(nil, defaultEmptyTurnNudges, "worker-1 · #1")
		normal := []llm.Message{{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{llm.TextBlock("scan complete, no open ports found")},
		}}
		if _, blocking, _ := h.Stop(context.Background(), normal); blocking != nil {
			t.Fatalf("normal wrap-up misjudged as an empty turn: %v", blocking)
		}
	})

	t.Run("allows wrap-up after the limit is reached", func(t *testing.T) {
		const limit = 5
		h := agent.WrapIdleTurnHooks(nil, limit, "worker-1 · #1")
		for i := 1; i <= limit; i++ {
			if _, blocking, _ := h.Stop(context.Background(), empty); len(blocking) != 1 {
				t.Fatalf("attempt %d should still be within quota, blocking = %v", i, blocking)
			}
		}
		if _, blocking, _ := h.Stop(context.Background(), empty); blocking != nil {
			t.Fatalf("still injecting beyond the limit: %v", blocking)
		}
	})

	t.Run("does not intervene when disabled by config", func(t *testing.T) {
		h := agent.WrapIdleTurnHooks(nil, 0, "worker-1 · #1")
		if _, blocking, _ := h.Stop(context.Background(), empty); blocking != nil {
			t.Fatalf("still injecting when disabled: %v", blocking)
		}
	})

	t.Run("does not stack when inner decides a hard stop", func(t *testing.T) {
		h := agent.WrapIdleTurnHooks(fakeHooks{prevent: true, msg: "guard refused to finish"}, defaultEmptyTurnNudges, "worker-1 · #1")
		prevent, blocking, msg := h.Stop(context.Background(), empty)
		if !prevent || msg != "guard refused to finish" || blocking != nil {
			t.Fatalf("inner hard stop was rewritten: prevent=%v blocking=%v msg=%q", prevent, blocking, msg)
		}
	})

	t.Run("does not stack when inner already wants to continue", func(t *testing.T) {
		h := agent.WrapIdleTurnHooks(fakeHooks{blocking: []string{"guard's reason to continue"}}, defaultEmptyTurnNudges, "worker-1 · #1")
		_, blocking, _ := h.Stop(context.Background(), empty)
		if len(blocking) != 1 || blocking[0] != "guard's reason to continue" {
			t.Fatalf("inner continue message was rewritten: %v", blocking)
		}
	})
}

func TestIdleIncompleteSettlesExhausted(t *testing.T) {
	if !agent.IdleIncomplete(harness.ReasonCompleted, "", "end_turn", agent.WriteCounts{}) {
		t.Fatal("empty completed worker with no writes must not count as done")
	}
}
