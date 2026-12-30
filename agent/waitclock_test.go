package agent

import (
	"context"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func TestExhaustedReason(t *testing.T) {
	cases := []struct {
		name   string
		reason harness.TerminalReason
		err    error
		want   string
	}{
		{"turn cap", harness.ReasonMaxTurns, nil, ExhaustedTurnCap},
		{"time cap", harness.ReasonTimeout, nil, ExhaustedTimeCap},
		{"model error", harness.ReasonModelError, context.Canceled, ExhaustedLLMError},
		{"error overrides reason", harness.ReasonTimeout, context.DeadlineExceeded, ExhaustedLLMError},
		{"completed", harness.ReasonCompleted, nil, ""},
	}
	for _, tc := range cases {
		if got := ExhaustedReason(tc.reason, tc.err); got != tc.want {
			t.Errorf("%s: ExhaustedReason=%q want %q", tc.name, got, tc.want)
		}
	}
}

func TestLLMWaitClockPausedAccounting(t *testing.T) {
	clock := NewLLMWaitClock()
	end := clock.Begin()
	time.Sleep(15 * time.Millisecond)
	if clock.Paused() < 10*time.Millisecond {
		t.Fatalf("in-flight wait not counted: %v", clock.Paused())
	}
	end()
	end() // idempotent
	first := clock.Paused()
	if first < 10*time.Millisecond {
		t.Fatalf("paused=%v", first)
	}
	clock.Begin()() // empty wait
	if got := clock.Paused(); got < first {
		t.Fatalf("paused went backwards: %v < %v", got, first)
	}
}

// TestHarnessBudgetPausesDuringLLMWait proves the run's MaxDuration is measured
// against active time: an LLM turn longer than the whole budget still completes
// when the wait clock marks that turn as paused.
func TestHarnessBudgetPausesDuringLLMWait(t *testing.T) {
	clock := NewLLMWaitClock()
	calls := 0
	turns := [][]llm.StreamEvent{
		{
			{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: "Sleep"},
			{Type: llm.SEToolInputJSON, Text: `{"seconds":0}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			{Type: llm.SEMessageStop},
		},
		{
			{Type: llm.SETextDelta, Text: "done"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			{Type: llm.SEMessageStop},
		},
	}
	callModel := func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		evs := turns[calls]
		calls++
		return func(yield func(llm.StreamEvent, error) bool) {
			end := clock.Begin()
			time.Sleep(80 * time.Millisecond) // slow LLM turn, longer than MaxDuration
			end()
			for _, ev := range evs {
				if !yield(ev, nil) {
					return
				}
			}
		}
	}
	var term *harness.Terminal
	for ev, err := range harness.Query(context.Background(), harness.QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          actool.NewRegistry(actool.NewSleep()),
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
		MaxDuration:    50 * time.Millisecond,
		PausedTime:     clock.Paused,
	}, harness.QueryDeps{CallModel: callModel}) {
		if err != nil {
			t.Fatalf("event err: %v", err)
		}
		if ev.Kind == harness.KindResult {
			term = ev.Terminal
		}
	}
	if term == nil {
		t.Fatal("no terminal event")
	}
	if term.Reason != harness.ReasonCompleted || term.Text != "done" {
		t.Fatalf("reason=%v text=%q, want completed/done", term.Reason, term.Text)
	}
	if calls != 2 {
		t.Fatalf("calls=%d want 2", calls)
	}
}
