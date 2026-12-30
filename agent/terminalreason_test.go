package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/syrex1013/ThreatX/db"
)

func TestReasonHintCoversEveryTerminalReason(t *testing.T) {
	all := []harness.TerminalReason{
		harness.ReasonCompleted, harness.ReasonBlockingLimit, harness.ReasonImageError,
		harness.ReasonModelError, harness.ReasonAbortedStreaming, harness.ReasonAbortedTools,
		harness.ReasonPromptTooLong, harness.ReasonStopHookPrevented, harness.ReasonHookStopped,
		harness.ReasonMaxTurns, harness.ReasonTimeout,
	}
	for _, reason := range all {
		if strings.TrimSpace(reasonHint[reason]) == "" {
			t.Errorf("terminal reason %q has no explanation", reason)
		}
	}
}

func TestAbortCausePropagatesThroughRunContextChain(t *testing.T) {
	type key struct{}
	execCtx, cancelExec := context.WithCancelCause(context.Background())
	workCtx, cancelWork := context.WithCancelCause(execCtx)
	defer cancelWork(nil)
	valued := context.WithValue(workCtx, key{}, "task-1")
	runCtx, cancelRun := context.WithTimeoutCause(valued, time.Hour, AbortRunHardTimeout)
	defer cancelRun()

	cancelExec(AbortPausedByUser)
	code, _, text, ok := AbortReason(runCtx)
	if !ok || code != "paused_by_user" {
		t.Fatalf("code=%q ok=%v, want paused_by_user", code, ok)
	}
	if !strings.Contains(text, "frontier") {
		t.Fatalf("cause detail did not propagate: %q", text)
	}
}

func TestAbortReasonFallbacks(t *testing.T) {
	if _, _, _, ok := AbortReason(context.Background()); ok {
		t.Fatal("live context must not report an abort reason")
	}
	plain, cancel := context.WithCancel(context.Background())
	cancel()
	if code, _, _, ok := AbortReason(plain); !ok || code != "canceled_no_cause" {
		t.Fatalf("code=%q ok=%v, want canceled_no_cause", code, ok)
	}
	timed, cancelTimed := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancelTimed()
	<-timed.Done()
	if code, _, _, _ := AbortReason(timed); code != "deadline_exceeded" {
		t.Fatalf("code=%q, want deadline_exceeded", code)
	}
}

func TestTerminalTextAbortedNamesCauseAndHangingTool(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortKilledByPlanner)
	trace := &runTrace{startedAt: time.Now().Add(-90 * time.Second)}
	trace.start("tu_1", "Bash", `{"command":"nmap -p- 10.0.0.1"}`)
	term := &harness.Terminal{
		Reason: harness.ReasonAbortedTools,
		Err:    context.Canceled,
		Turns:  7,
		Usage:  llm.Usage{InputTokens: 1200, OutputTokens: 340},
	}
	summary, detail := terminalText(ctx, term, trace)
	if !strings.Contains(summary, "planner terminated") || strings.Contains(summary, "\n") {
		t.Fatalf("unexpected summary: %q", summary)
	}
	for _, want := range []string{"killed_by_planner", "aborted_tools", "7 turns", "Bash", "no result returned", "1200"} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail missing %q:\n%s", want, detail)
		}
	}
}

func TestTerminalTextDirectContextCancellationKeepsCause(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortChatStoppedByUser)
	summary, detail := terminalText(ctx, &harness.Terminal{Err: context.Canceled}, &runTrace{startedAt: time.Now()})
	if !strings.Contains(summary, "user stopped") || !strings.Contains(detail, "chat_stopped_by_user") {
		t.Fatalf("direct context cancellation lost cause: %q\n%s", summary, detail)
	}
	if !strings.Contains(detail, "context_canceled") {
		t.Fatalf("missing synthesized terminal label: %s", detail)
	}
}

func TestTerminalTextAbortedPreservesPartialOutput(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortPausedByUser)
	summary, detail := terminalText(ctx, &harness.Terminal{
		Reason: harness.ReasonAbortedStreaming,
		Text:   "the half-written answer generated so far",
	}, &runTrace{startedAt: time.Now()})
	if !strings.Contains(summary, "user paused") {
		t.Fatalf("abort summary lost cause: %q", summary)
	}
	if !strings.Contains(detail, "the half-written answer generated so far") {
		t.Fatalf("abort detail lost partial output: %s", detail)
	}
}

func TestTerminalTextCompletedToolNotBlamed(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortShutdown)
	trace := &runTrace{startedAt: time.Now()}
	trace.start("tu_1", "Read", `{"path":"/etc/hosts"}`)
	trace.done("tu_1")
	_, detail := terminalText(ctx, &harness.Terminal{Reason: harness.ReasonAbortedStreaming}, trace)
	if strings.Contains(detail, "no result returned") || !strings.Contains(detail, "returned normally") {
		t.Fatalf("completed tool was blamed:\n%s", detail)
	}
}

func TestTerminalTextNonAbortReasons(t *testing.T) {
	trace := &runTrace{startedAt: time.Now()}
	summary, _ := terminalText(context.Background(), &harness.Terminal{Reason: harness.ReasonMaxTurns}, trace)
	if !strings.Contains(summary, "run budget cap") || strings.Contains(summary, "interrupted") {
		t.Fatalf("unexpected max_turns summary: %q", summary)
	}
	summary, detail := terminalText(context.Background(), &harness.Terminal{
		Reason: harness.ReasonModelError, Err: errors.New("429 rate limited"),
	}, trace)
	if !strings.Contains(summary, "model_error") || !strings.Contains(detail, "429 rate limited") {
		t.Fatalf("model_error detail incomplete: %q\n%s", summary, detail)
	}
}

func TestAbortCausesAreWellFormed(t *testing.T) {
	all := []*AbortCause{
		AbortPausedByUser, AbortPausedByOrchestrator, AbortTaskDeleted, AbortPausedOnReload,
		AbortGoalMet, AbortSettleDrainTimeout, AbortKilledByPlanner, AbortWorkPausedByUser,
		AbortWorkCancelledByUser, AbortWorkClaimLost, AbortWorkFinished, AbortPausedRaceGuard,
		AbortChatStoppedByUser, AbortChatPausedWithTask, AbortChatTurnFinished,
		AbortShutdown, AbortRunHardTimeout,
	}
	seen := map[string]bool{}
	for _, abort := range all {
		switch {
		case abort.Code == "" || seen[abort.Code]:
			t.Errorf("missing or duplicate code: %q", abort.Code)
		case abort.Short == "" || utf8.RuneCountInString(abort.Short) > 40:
			t.Errorf("%s has invalid short text: %q", abort.Code, abort.Short)
		case utf8.RuneCountInString(abort.Text) <= utf8.RuneCountInString(abort.Short):
			t.Errorf("%s detail must be longer than short text", abort.Code)
		}
		seen[abort.Code] = true
	}
}

func TestRunInterruptionInfoAbortedToolsShutdown(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortShutdown)
	trace := &runTrace{startedAt: time.Now().Add(-46 * time.Second)}
	trace.start("tu_1", "Bash", `{"command":"nmap -p- 10.0.0.1"}`)
	term := &harness.Terminal{
		Reason: harness.ReasonAbortedTools, Err: context.Canceled, Turns: 1,
		Usage: llm.Usage{InputTokens: 900, OutputTokens: 120, CacheReadTokens: 40},
	}
	info := runInterruptionInfo(ctx, term, trace)
	if info == nil {
		t.Fatal("expected interruption info")
	}
	if info.TerminalState != "aborted_tools" || info.Cause != "shutdown" {
		t.Fatalf("state=%q cause=%q", info.TerminalState, info.Cause)
	}
	if info.Stage != "tool_execution" || !info.WillRetry {
		t.Fatalf("stage=%q will_retry=%v", info.Stage, info.WillRetry)
	}
	if !strings.Contains(info.Summary, "resume automatically") {
		t.Fatalf("summary=%q", info.Summary)
	}
	if info.Turns != 1 || info.DurationS < 45 || info.LastTool == nil ||
		info.LastTool.Name != "Bash" || info.LastTool.Status != "in_flight" {
		t.Fatalf("turns=%d dur=%v tool=%+v", info.Turns, info.DurationS, info.LastTool)
	}
	if info.Tokens == nil || info.Tokens.Input != 900 || info.Tokens.CacheRead != 40 {
		t.Fatalf("tokens=%+v", info.Tokens)
	}
	if info.UnderlyingError != "context canceled" {
		t.Fatalf("underlying=%q", info.UnderlyingError)
	}
}

func TestRunInterruptionInfoKilledByPlanner(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortKilledByPlanner)
	info := runInterruptionInfo(ctx, &harness.Terminal{Reason: harness.ReasonAbortedStreaming, Err: context.Canceled}, &runTrace{startedAt: time.Now()})
	if info.Cause != "killed_by_planner" || info.WillRetry {
		t.Fatalf("cause=%q will_retry=%v", info.Cause, info.WillRetry)
	}
	if info.Stage != "model_output" || info.TerminalState != "aborted_model" {
		t.Fatalf("stage=%q state=%q", info.Stage, info.TerminalState)
	}
	if !strings.Contains(info.Summary, "planner") {
		t.Fatalf("summary=%q", info.Summary)
	}
}

func TestRunInterruptionInfoTimeoutAndUserPause(t *testing.T) {
	info := runInterruptionInfo(context.Background(), &harness.Terminal{Reason: harness.ReasonTimeout, Turns: 12}, &runTrace{})
	if info.TerminalState != "timeout" || info.Cause != "task_timeout" || info.WillRetry {
		t.Fatalf("timeout: state=%q cause=%q retry=%v", info.TerminalState, info.Cause, info.WillRetry)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortPausedByUser)
	info = runInterruptionInfo(ctx, &harness.Terminal{Reason: harness.ReasonAbortedTools, Err: context.Canceled}, &runTrace{})
	if info.Cause != "paused_by_user" || !info.WillRetry || info.Summary != "Paused by operator" {
		t.Fatalf("pause: cause=%q retry=%v summary=%q", info.Cause, info.WillRetry, info.Summary)
	}
}

func TestRunInterruptionMetadataMergesWithLLMError(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortShutdown)
	a := db.Activity{Kind: "result"}
	a = withLLMErrorMeta(a, errors.New("provider: status 402"))
	a = withRunInterruptionMeta(ctx, a, &harness.Terminal{Reason: harness.ReasonAbortedTools, Err: context.Canceled}, &runTrace{startedAt: time.Now()})
	var m map[string]json.RawMessage
	if err := json.Unmarshal(a.Metadata, &m); err != nil {
		t.Fatalf("metadata not JSON: %v", err)
	}
	if _, ok := m["llm_error"]; !ok {
		t.Fatal("llm_error key lost after merge")
	}
	var ri RunInterruption
	if err := json.Unmarshal(m["run_interruption"], &ri); err != nil || ri.Cause != "shutdown" {
		t.Fatalf("run_interruption=%s err=%v", m["run_interruption"], err)
	}
}

func TestFirstLineCapsByRuneNotByte(t *testing.T) {
	if got := firstLine(strings.Repeat("αβ", 10), 5); got != "αβαβα…" {
		t.Fatalf("firstLine split a Unicode character: %q", got)
	}
	if got := firstLine("head\ntail", 100); got != "head" {
		t.Fatalf("firstLine did not stop at newline: %q", got)
	}
}
