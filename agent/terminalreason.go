package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/syrex1013/ThreatX/db"
)

// runTrace retains the latest tool call so an interrupted run can identify the
// operation that was still in flight.
type runTrace struct {
	startedAt time.Time
	id        string
	name      string
	input     string
	at        time.Time
	pending   bool
}

func (t *runTrace) start(id, name, input string) {
	t.id, t.name, t.input, t.at, t.pending = id, name, input, time.Now(), true
}

func (t *runTrace) done(id string) {
	if id == t.id {
		t.pending = false
	}
}

var reasonHint = map[harness.TerminalReason]string{
	harness.ReasonCompleted:         "the model ended this turn normally but left no text summary; facts and assets are as recorded by this turn's tool calls",
	harness.ReasonMaxTurns:          "reached the turn cap (MaxTurns): the SDK ran the wrap-up and wrote back facts and assets; the intent is marked exhausted so the planner can continue in a different direction, rather than being treated as failed",
	harness.ReasonTimeout:           "reached this run's wall-clock budget (MaxDuration): at the deadline the in-flight tool is interrupted and the run settles in place, writing back the identified facts and assets; the intent is marked exhausted",
	harness.ReasonModelError:        "the model or API call failed (network, auth, rate limiting, provider 5xx, etc.) and retries were exhausted, so the intent is marked blocked — a transport-layer failure means this intent was barely explored; check its execution (get_worker_trace) before deciding whether to redispatch or switch tactics",
	harness.ReasonBlockingLimit:     "context length hit the hard cap and the request was intercepted before being sent; narrow the intent's granularity or compress tool output",
	harness.ReasonPromptTooLong:     "the prompt was too long and context-compaction retries were exhausted; cannot continue",
	harness.ReasonImageError:        "the current model does not support this turn's multimodal content; switch to a vision-capable model or avoid returning images from tools",
	harness.ReasonStopHookPrevented: "a Stop hook prevented this turn from ending and the run could not continue afterwards; check whether the task's Guard rules are too strict",
	harness.ReasonHookStopped:       "a tool or hook actively stopped execution, e.g. an out-of-scope target or a banned command; check the interception note on the last tool_result",
	harness.ReasonAbortedStreaming:  "the run was cancelled while the model was streaming its output",
	harness.ReasonAbortedTools:      "the run was cancelled during tool execution",
}

// Exhausted reason codes recorded in intent payload.metadata for the UI.
const (
	ExhaustedTurnCap  = "turn_cap"
	ExhaustedTimeCap  = "time_cap"
	ExhaustedLLMError = "llm_error"
	ExhaustedIdleTurn = "idle_turn"
)

// ExhaustedReason classifies why a worker run ended without normal completion:
// turn cap → turn_cap, wall-clock cap → time_cap, provider/LLM failure → llm_error.
// Returns "" for a normal completion. An idle-turn finish is classified by the
// engine as idle_turn, because ReasonCompleted alone does not distinguish it.
func ExhaustedReason(reason harness.TerminalReason, err error) string {
	if err != nil || reason == harness.ReasonModelError {
		return ExhaustedLLMError
	}
	switch reason {
	case harness.ReasonMaxTurns:
		return ExhaustedTurnCap
	case harness.ReasonTimeout:
		return ExhaustedTimeCap
	default:
		return ""
	}
}

// refusalHint explains a turn the provider declined (see IsRefusalStop).
const refusalHint = "the provider's safety system declined this request, so the model produced no output; the intent was not completed, and resending the same request unchanged is expected to be refused again. With LLM Recording on, the raw response carries the provider's stop details"

// terminalText renders a terminal event with no final text into a compact summary
// and a Markdown detail block.
func terminalText(ctx context.Context, term *harness.Terminal, tr *runTrace) (string, string) {
	reason := term.Reason
	aborted := reason == harness.ReasonAbortedStreaming || reason == harness.ReasonAbortedTools
	// Prompt may return ctx.Err directly without a terminal event. Preserve the
	// cancellation cause instead of falling back to an empty/unknown terminal reason.
	if reason == "" && ctx.Err() != nil {
		aborted = true
	}
	// A provider refusal has no text and no tool calls, so the harness ends it as
	// ReasonCompleted. Only the recorded stop reason tells the two apart.
	stop := LastStopReason(ctx)
	refused := reason == harness.ReasonCompleted && IsRefusalStop(stop)

	var sum string
	if aborted {
		code, short, _, ok := AbortReason(ctx)
		if !ok {
			short = "cancellation reason unavailable"
		}
		stage := "mid-execution"
		switch reason {
		case harness.ReasonAbortedStreaming:
			stage = "the model output stage"
		case harness.ReasonAbortedTools:
			stage = "the tool execution stage"
		}
		if code == "operator_handoff" {
			sum = "(paused for operator input: " + short + "; waiting for operator reply)"
		} else {
			sum = "(run interrupted: " + short + "; stopped during " + stage + progressSuffix(term, tr) + ", unfinished)"
		}
	} else if reason == harness.ReasonMaxTurns || reason == harness.ReasonTimeout {
		sum = "(run budget cap reached (" + string(reason) + "); wrap-up wrote back facts" + progressSuffix(term, tr) + "; no text summary this run)"
	} else if refused {
		sum = "(no text summary; provider refusal (stop_reason " + stop + "): " + firstLine(refusalHint, 80) + ")"
	} else {
		hint := terminalReasonHint(reason)
		sum = "(no text summary; terminal state " + terminalReasonLabel(reason) + ": " + firstLine(hint, 80) + ")"
	}

	var b strings.Builder
	b.WriteString(sum)
	b.WriteString("\n\n")
	displayReason := terminalReasonLabel(reason)
	if refused {
		fmt.Fprintf(&b, "- **Terminal state**: `%s`, but the last model call ended with stop_reason `%s` - %s\n", displayReason, stop, refusalHint)
	} else {
		fmt.Fprintf(&b, "- **Terminal state**: `%s` - %s\n", displayReason, terminalReasonHint(reason))
	}
	if aborted {
		code, _, why, ok := AbortReason(ctx)
		if ok {
			fmt.Fprintf(&b, "- **Interruption cause** (`%s`): %s\n", code, why)
		} else {
			b.WriteString("- **Interruption cause**: unavailable; the cancelling side may not have attached a named cause via context.WithCancelCause\n")
		}
	}
	if term.Err != nil {
		fmt.Fprintf(&b, "- **Underlying error**: `%v`\n", term.Err)
	}
	if aborted && strings.TrimSpace(term.Text) != "" {
		b.WriteString("- **Partial output generated before cancellation**:\n\n")
		b.WriteString(term.Text)
		b.WriteString("\n\n")
	}
	if term.Turns > 0 {
		fmt.Fprintf(&b, "- **Executed**: %d model turns\n", term.Turns)
	}
	if !tr.startedAt.IsZero() {
		fmt.Fprintf(&b, "- **Run duration**: %s\n", roundDur(time.Since(tr.startedAt)))
	}
	if u := term.Usage; u.InputTokens+u.OutputTokens+u.CacheReadTokens+u.CacheWriteTokens > 0 {
		fmt.Fprintf(&b, "- **Total tokens**: input %d / output %d / cache read %d / cache write %d\n",
			u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens)
	}
	if tr.name == "" {
		b.WriteString("- **Tool calls**: the run ended before any tool call was made\n")
	} else if tr.pending {
		fmt.Fprintf(&b, "- **Tool in flight at interruption**: `%s` (ran for %s, **no result returned**)\n\n  ```json\n  %s\n  ```\n",
			tr.name, roundDur(time.Since(tr.at)), firstLine(tr.input, 300))
	} else {
		fmt.Fprintf(&b, "- **Last tool before interruption**: `%s` (returned normally)\n", tr.name)
	}
	return sum, b.String()
}

// RunInterruptionTokens mirrors llm.Usage for the metadata payload.
type RunInterruptionTokens struct {
	Input      int `json:"input"`
	Output     int `json:"output"`
	CacheRead  int `json:"cache_read"`
	CacheWrite int `json:"cache_write"`
}

// RunInterruptionTool identifies the tool call in flight (or last completed)
// when the run ended.
type RunInterruptionTool struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "in_flight" | "completed"
}

// RunInterruption is the structured payload attached to terminal-state
// activities as metadata.run_interruption, mirroring metadata.llm_error, so the
// UI renders a calm status card instead of the raw Markdown bullet block. The
// plain-text detail stays as the fallback for logs, exports and legacy clients.
type RunInterruption struct {
	TerminalState   string                 `json:"terminal_state"`
	Cause           string                 `json:"cause,omitempty"`
	Summary         string                 `json:"summary"`
	Stage           string                 `json:"stage,omitempty"`
	WillRetry       bool                   `json:"will_retry"`
	Turns           int                    `json:"turns,omitempty"`
	DurationS       float64                `json:"duration_s,omitempty"`
	Tokens          *RunInterruptionTokens `json:"tokens,omitempty"`
	LastTool        *RunInterruptionTool   `json:"last_tool,omitempty"`
	UnderlyingError string                 `json:"underlying_error,omitempty"`
}

// runInterruptionInfo classifies a terminal event into the structured payload.
// It returns nil only when there is genuinely nothing to report (no terminal
// event and no cancellation).
func runInterruptionInfo(ctx context.Context, term *harness.Terminal, tr *runTrace) *RunInterruption {
	if term == nil {
		return nil
	}
	reason := term.Reason
	aborted := reason == harness.ReasonAbortedStreaming || reason == harness.ReasonAbortedTools
	if reason == "" && ctx.Err() != nil {
		aborted = true
	}

	info := &RunInterruption{TerminalState: interruptionState(reason, ctx)}
	info.Cause = interruptionCause(ctx, term, aborted)
	info.Summary = interruptionSummary(info.Cause, reason, ctx)
	info.Stage = interruptionStage(reason)
	info.WillRetry = interruptionWillRetry(info.Cause)
	info.Turns = term.Turns
	if tr != nil && !tr.startedAt.IsZero() {
		info.DurationS = time.Since(tr.startedAt).Seconds()
		if tr.name != "" {
			status := "completed"
			if tr.pending {
				status = "in_flight"
			}
			info.LastTool = &RunInterruptionTool{Name: tr.name, Status: status}
		}
	}
	if u := term.Usage; u.InputTokens+u.OutputTokens+u.CacheReadTokens+u.CacheWriteTokens > 0 {
		info.Tokens = &RunInterruptionTokens{
			Input: u.InputTokens, Output: u.OutputTokens,
			CacheRead: u.CacheReadTokens, CacheWrite: u.CacheWriteTokens,
		}
	}
	if term.Err != nil {
		info.UnderlyingError = term.Err.Error()
	}
	return info
}

// interruptionState maps the harness terminal reason onto the card's
// terminal_state vocabulary; aborted runs additionally fold in the abort cause
// when the reason itself carries none (direct context cancellation).
func interruptionState(reason harness.TerminalReason, ctx context.Context) string {
	switch reason {
	case harness.ReasonAbortedTools:
		return "aborted_tools"
	case harness.ReasonAbortedStreaming:
		return "aborted_model"
	case harness.ReasonTimeout:
		return "timeout"
	case harness.ReasonMaxTurns:
		return "max_turns"
	case harness.ReasonModelError:
		return "error"
	case "":
		// Direct context cancellation carries the abort code as the state.
		if code, _, _, ok := AbortReason(ctx); ok {
			return code
		}
		return "context_canceled"
	default:
		return string(reason)
	}
}

// interruptionCause resolves the named abort cause for cancelled runs and a
// coarse cause for budget/model terminals.
func interruptionCause(ctx context.Context, term *harness.Terminal, aborted bool) string {
	if aborted || ctx.Err() != nil {
		if code, _, _, ok := AbortReason(ctx); ok {
			return code
		}
		return "context_canceled"
	}
	switch term.Reason {
	case harness.ReasonTimeout:
		return "task_timeout"
	case harness.ReasonMaxTurns:
		return "turn_cap"
	case harness.ReasonModelError:
		return "worker_error"
	default:
		return ""
	}
}

// interruptionSummary is the one-line human message shown on the card.
func interruptionSummary(cause string, reason harness.TerminalReason, ctx context.Context) string {
	switch cause {
	case "shutdown":
		return "Interrupted by backend restart — intent will resume automatically"
	case "paused_by_user", "work_paused_by_user", "paused_by_orchestrator":
		return "Paused by operator"
	case "operator_handoff":
		return "Paused for operator input"
	case "killed_by_planner":
		return "Stopped by planner"
	case "task_deleted":
		return "Task deleted"
	case "goal_met":
		return "Task marked complete by planner"
	case "work_claim_lost":
		return "Claim lost — another worker took over"
	case "task_timeout", "run_hard_timeout", "deadline_exceeded":
		return "Run timed out"
	case "turn_cap":
		return "Run hit the turn cap"
	case "worker_error":
		return "Model call failed"
	default:
		// Unmapped causes and cause-less terminals: the abort's short text when
		// present, else the terminal reason's hint.
		if _, short, _, ok := AbortReason(ctx); ok && short != "" {
			return firstLine(short, 120)
		}
		return firstLine(terminalReasonHint(reason), 120)
	}
}

// interruptionStage names the pipeline stage an aborted run died in.
func interruptionStage(reason harness.TerminalReason) string {
	switch reason {
	case harness.ReasonAbortedTools:
		return "tool_execution"
	case harness.ReasonAbortedStreaming:
		return "model_output"
	default:
		return "unknown"
	}
}

// interruptionWillRetry reports whether the interrupted work resumes by itself:
// process restarts and operator pauses reset running intents to open, while
// planner kills, deletions and goal completion deliberately do not.
func interruptionWillRetry(cause string) bool {
	switch cause {
	case "shutdown", "paused_on_reload", "paused_race_guard",
		"paused_by_user", "work_paused_by_user", "paused_by_orchestrator",
		"operator_handoff", "work_claim_lost", "chat_paused_with_task":
		return true
	default:
		return false
	}
}

// withRunInterruptionMeta attaches the structured run_interruption payload to
// an activity's metadata, merging with any keys already present (e.g. llm_error).
func withRunInterruptionMeta(ctx context.Context, a db.Activity, term *harness.Terminal, tr *runTrace) db.Activity {
	info := runInterruptionInfo(ctx, term, tr)
	if info == nil {
		return a
	}
	return mergeActivityMeta(a, "run_interruption", info)
}

// mergeActivityMeta sets key=value inside the activity's metadata JSON object,
// preserving keys written earlier (llm_error, operator_prompt, ...).
func mergeActivityMeta(a db.Activity, key string, v any) db.Activity {
	blob, err := json.Marshal(map[string]any{key: v})
	if err != nil {
		return a
	}
	a.Metadata = mergeMetaBlob(a.Metadata, blob)
	return a
}

func terminalReasonLabel(reason harness.TerminalReason) string {
	if reason == "" {
		return "context_canceled"
	}
	return string(reason)
}

func terminalReasonHint(reason harness.TerminalReason) string {
	if hint := reasonHint[reason]; hint != "" {
		return hint
	}
	if reason == "" {
		return "the run's context was cancelled, but no Terminal event was produced underneath"
	}
	return "unknown terminal state; harness may have added a TerminalReason — please add it to reasonHint"
}

func progressSuffix(term *harness.Terminal, tr *runTrace) string {
	var parts []string
	if term.Turns > 0 {
		parts = append(parts, fmt.Sprintf("%d turns", term.Turns))
	}
	if !tr.startedAt.IsZero() {
		parts = append(parts, roundDur(time.Since(tr.startedAt)))
	}
	if len(parts) == 0 {
		return ""
	}
	return ", ran for " + strings.Join(parts, " / ")
}

func roundDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	case d < time.Hour:
		return d.Round(time.Second).String()
	default:
		return d.Round(time.Minute).String()
	}
}
