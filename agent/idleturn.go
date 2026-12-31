package agent

import (
	"context"
	"log"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// DefaultIdleTurnNudges gives a thinking-only turn more chances before a run
// gives up: reasoning models occasionally answer with thinking only, and ending
// on the first two nudges dropped intents that had written nothing yet.
const DefaultIdleTurnNudges = 3

// IdleTurnNudge is injected when the latest assistant turn produced only thinking.
const IdleTurnNudge = "[Idle-turn reminder] Your last turn produced only thinking — no body reply and no tool calls — " +
	"so this turn yielded nothing. Execute the next step you just planned: either call a tool or write your conclusion. Do not repeat the thinking."

type idleTurnLimitKey struct{}

// WithIdleTurnLimit sets how many idle-turn nudges one run may inject.
// 0 disables the layer. A missing value uses DefaultIdleTurnNudges.
func WithIdleTurnLimit(ctx context.Context, limit int) context.Context {
	return context.WithValue(ctx, idleTurnLimitKey{}, limit)
}

// IdleTurnLimit returns the nudge cap for ctx, or DefaultIdleTurnNudges when unset.
func IdleTurnLimit(ctx context.Context) int {
	if ctx == nil {
		return DefaultIdleTurnNudges
	}
	if n, ok := ctx.Value(idleTurnLimitKey{}).(int); ok {
		return n
	}
	return DefaultIdleTurnNudges
}

// IsThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call.
func IsThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

// IdleIncomplete reports a worker run that ended as a normal completion with no
// written reply and nothing persisted. A provider refusal is left alone: rerunning
// or marking that intent exhausted would only send the same request again.
func IdleIncomplete(reason harness.TerminalReason, finalText, stopReason string, wrote WriteCounts) bool {
	return reason == harness.ReasonCompleted &&
		wrote.Total() == 0 &&
		strings.TrimSpace(finalText) == "" &&
		!IsRefusalStop(stopReason)
}

type promptFireHooks interface {
	FireSessionStart(context.Context)
	FireUserPromptSubmit(context.Context, string) string
}

// idleTurnHooks continues a run whose latest turn was thinking-only. inner may be nil.
type idleTurnHooks struct {
	inner  harness.HookRunner
	nudges *atomic.Int64
	limit  int
	label  string
}

// WrapIdleTurnHooks adds the idle-turn continuation in front of hooks.
func WrapIdleTurnHooks(hooks harness.HookRunner, limit int, label string) harness.HookRunner {
	return idleTurnHooks{inner: hooks, nudges: &atomic.Int64{}, limit: limit, label: label}
}

func (h idleTurnHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h idleTurnHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h idleTurnHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	if prevent || len(blocking) > 0 {
		return prevent, blocking, msg
	}
	blocking = NudgeIdleTurn(ctx, messages, h.nudges, h.limit, h.label)
	return false, blocking, ""
}

func (h idleTurnHooks) FireSessionStart(ctx context.Context) {
	forwardSessionStart(h.inner, ctx)
}

func (h idleTurnHooks) FireUserPromptSubmit(ctx context.Context, prompt string) string {
	return forwardUserPromptSubmit(h.inner, ctx, prompt)
}

func forwardSessionStart(inner harness.HookRunner, ctx context.Context) {
	if f, ok := inner.(promptFireHooks); ok {
		f.FireSessionStart(ctx)
	}
}

func forwardUserPromptSubmit(inner harness.HookRunner, ctx context.Context, prompt string) string {
	if f, ok := inner.(promptFireHooks); ok {
		return f.FireUserPromptSubmit(ctx, prompt)
	}
	return ""
}

// idleTurnWrapupNudge is injected on the last allowed continuation: the run is
// about to end anyway, so the model must write back what it learned instead of
// letting it stay stranded in thinking (B3).
const idleTurnWrapupNudge = "[Idle-turn reminder] This is the final continuation before this run ends. Before anything else, write back what you have learned: record_fact calls for concrete observations, results, and negative results (with evidence), then state your conclusion. Do not start new exploration."

// NudgeIdleTurn returns the reminder to inject, or nil when this turn should end.
// nudges is the per-run counter. limit <= 0 disables the layer.
func NudgeIdleTurn(ctx context.Context, messages []llm.Message, nudges *atomic.Int64, limit int, label string) []string {
	if nudges == nil || limit <= 0 || !IsThinkingOnlyTurn(messages) {
		return nil
	}
	if stop := LastStopReason(ctx); IsRefusalStop(stop) {
		log.Printf("[work %s] provider refused the turn (stop_reason=%s), not injecting an idle-turn rerun", label, stop)
		return nil
	}
	n := nudges.Add(1)
	if n > int64(limit) {
		log.Printf("[work %s] idle turns (thinking only, no body text, no tools) reached the rerun cap %d, letting it finish", label, limit)
		return nil
	}
	if n == int64(limit) {
		log.Printf("[work %s] idle turn reached the final rerun (%d/%d), injecting wrap-up instruction", label, n, limit)
		return []string{idleTurnWrapupNudge}
	}
	log.Printf("[work %s] idle turn (thinking only, no body text, no tools), injecting rerun instruction (%d/%d)", label, n, limit)
	return []string{IdleTurnNudge}
}
