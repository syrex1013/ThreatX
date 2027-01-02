package agent

import (
	"fmt"
	"log/slog"

	"context"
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
		slog.Info(fmt.Sprintf("[work %s] provider refused the turn (stop_reason=%s), not injecting an idle-turn rerun", label, stop))
		return nil
	}
	n := nudges.Add(1)
	if n > int64(limit) {
		slog.Info(fmt.Sprintf("[work %s] idle turns (thinking only, no body text, no tools) reached the rerun cap %d, letting it finish", label, limit))
		return nil
	}
	if n == int64(limit) {
		slog.Info(fmt.Sprintf("[work %s] idle turn reached the final rerun (%d/%d), injecting wrap-up instruction", label, n, limit))
		return []string{idleTurnWrapupNudge}
	}
	slog.Info(fmt.Sprintf("[work %s] idle turn (thinking only, no body text, no tools), injecting rerun instruction (%d/%d)", label, n, limit))
	return []string{IdleTurnNudge}
}

// WriteBackNudge is injected once when a worker probed and then tried to stop
// without persisting any observation.
const WriteBackNudge = "[Write-back reminder] You ran probes but recorded nothing. Before ending, write back concrete positive or negative observations with record_fact, record_coverage, or memory_remember. Do not repeat probes already run."

var writeBackPersistTools = map[string]bool{
	"record_fact": true, "insert_assets": true, "report_finding": true, "update_finding_report": true,
	"memory_remember": true, "record_coverage": true, "dead_host": true, "route_catalog": true,
	"auth_matrix": true, "failed_angles": true, "ask_operator": true,
}

var writeBackProbeTools = map[string]bool{
	"Bash": true, "WebFetch": true, "http_request": true, "dir_probe": true, "nuclei_scan": true,
	"waf_bypass": true, "race_http": true, "ssrf_probe": true, "tcp_probe": true, "sql_probe": true,
	"raw_http": true, "waf_probe": true, "waf_differential": true,
}

type writeBackHooks struct {
	inner harness.HookRunner
	fired *atomic.Bool
	label string
}

// WrapWriteBackHooks adds a one-shot reminder when a worker stops after probes
// with nothing persisted. inner may be nil.
func WrapWriteBackHooks(hooks harness.HookRunner, label string) harness.HookRunner {
	return writeBackHooks{inner: hooks, fired: &atomic.Bool{}, label: label}
}

func (h writeBackHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h writeBackHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h writeBackHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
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
	blocking = NudgeWriteBack(ctx, messages, h.fired, h.label)
	return false, blocking, ""
}

func (h writeBackHooks) FireSessionStart(ctx context.Context) {
	forwardSessionStart(h.inner, ctx)
}

func (h writeBackHooks) FireUserPromptSubmit(ctx context.Context, prompt string) string {
	return forwardUserPromptSubmit(h.inner, ctx, prompt)
}

// NudgeWriteBack returns the reminder to inject, or nil when this stop should stand.
// fired is the per-run once flag.
func NudgeWriteBack(ctx context.Context, messages []llm.Message, fired *atomic.Bool, label string) []string {
	if fired == nil || fired.Load() {
		return nil
	}
	if IsRefusalStop(LastStopReason(ctx)) {
		return nil
	}
	if IsThinkingOnlyTurn(messages) {
		return nil
	}
	probed, persisted := transcriptProbeAndPersist(messages)
	if !probed || persisted {
		return nil
	}
	if !fired.CompareAndSwap(false, true) {
		return nil
	}
	slog.Info(fmt.Sprintf("[work %s] probes with no persisted write-back, injecting one reminder", label))
	return []string{WriteBackNudge}
}

func transcriptProbeAndPersist(messages []llm.Message) (probed, persisted bool) {
	for _, m := range messages {
		for _, b := range m.ToolUses() {
			if writeBackPersistTools[b.Name] {
				persisted = true
			}
			if writeBackProbeTools[b.Name] {
				probed = true
			}
		}
	}
	return probed, persisted
}
