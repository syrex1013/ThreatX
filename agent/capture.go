package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/sidequestion"
)

// captureRun drives one agent turn-to-completion over Session.Prompt and emits a
// coalesced ActivityRecord per execution step (tool_use / tool_result / text /
// thinking / result). It is shared by every LLM agent in the system (worker,
// planner, …) so their execution is visible instead of a black box — the old
// agentcore.Run discarded every event. The emitted records carry only
// Kind/Tool/ToolUseID/IsError/Summary/Detail; the caller's emit fills in
// IntentID/Worker. Returns the final assistant text + terminal error.
//
// KindText/KindThinking arrive as streaming deltas (one event per fragment); a
// contiguous run is coalesced into a single record so the trace shows whole
// messages, not dozens of fragments.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	opts.SystemPrompt = WithAgentLanguageBlock(opts.SystemPrompt)
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)
	return captureRunSession(ctx, s, input, emit)
}

// captureRunSession is captureRun over an existing session, so a caller can run
// multiple prompts on the SAME conversation (e.g. a settlement round that reuses
// the worker's accumulated context after the main run hit max_turns).
func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	ctx, cancelPoll := context.WithCancelCause(ctx)
	defer cancelPoll(nil)
	pollDet := newPollLoopDetector()
	gateHooks, _ := gateConstantHooksFromContext(ctx)
	gateDet := newGateConstantDetector(gateHooks)
	ctx, auditTrace := intercept.WithTrace(ctx, input, approvalHistory(s.Messages()))
	defer auditTrace.Finish()
	// Observe each model call's stop reason, so a provider refusal is reported as
	// one (terminalText) and is not answered with an idle-turn rerun. Reuse a
	// tracker the caller already attached so the worker can read the last stop.
	if !hasStopTracker(ctx) {
		ctx = WithStopTracker(ctx)
	}
	var reason harness.TerminalReason
	var recMu sync.Mutex
	rec := func(r db.Activity) {
		recMu.Lock()
		defer recMu.Unlock()
		if r.Kind == "text" || r.Kind == "tool_result" {
			auditTrace.Append(db.InterceptContextEntry{Kind: r.Kind, Tool: r.Tool, ToolUseID: r.ToolUseID, Text: r.Detail, IsError: r.IsError})
		}
		if emit != nil {
			emit(r)
		}
	}
	toolNames := map[string]string{} // tool_use id -> name, to label results

	var tbuf strings.Builder
	var tkind string
	var bufMu sync.Mutex
	flush := func() {
		bufMu.Lock()
		if tbuf.Len() == 0 {
			bufMu.Unlock()
			return
		}
		raw := tbuf.String()
		kind := tkind
		tbuf.Reset()
		tkind = ""
		bufMu.Unlock()
		if kind == "thinking" {
			rec(db.Activity{Kind: kind, Summary: raw, Detail: raw, Metadata: json.RawMessage(`{"thinking_delta":true}`)})
			return
		}
		text := strings.TrimSpace(raw)
		if text != "" {
			rec(db.Activity{Kind: kind, Summary: firstLine(text, 200), Detail: text})
		}
	}
	addDelta := func(kind, text string) {
		if text == "" {
			return
		}
		bufMu.Lock()
		if tkind != "" && tkind != kind {
			bufMu.Unlock()
			flush()
			bufMu.Lock()
		}
		tkind = kind
		tbuf.WriteString(text)
		bufMu.Unlock()
	}
	flushDone := make(chan struct{})
	go func() {
		t := time.NewTicker(900 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				flush()
			case <-flushDone:
				return
			}
		}
	}()
	defer close(flushDone)
	lastTool := &runTrace{startedAt: time.Now()}
	var lastUsage *llm.Usage

	var finalText string
	var rerr error
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			flush()
			if ctx.Err() != nil { // engine/user cancellation, not a provider failure
				term := &harness.Terminal{Reason: reason, Err: ctx.Err()}
				sum, detail := terminalText(ctx, term, lastTool)
				act := activityWithUsage(db.Activity{Kind: "result", IsError: false, Summary: firstLine(sum, 400), Detail: detail}, lastUsage)
				rec(withRunInterruptionMeta(ctx, act, term, lastTool))
				return finalText, reason, ctx.Err()
			}
			rec(activityWithUsage(withLLMErrorMeta(db.Activity{Kind: "result", IsError: true, Summary: "execution error: " + err.Error(), Detail: err.Error()}, err), lastUsage))
			return finalText, reason, err
		}
		switch ev.Kind {
		case harness.KindToolUse:
			if ev.ToolUse == nil {
				continue
			}
			intercept.TouchStatefulHeartbeat(ctx)
			flush()
			toolNames[ev.ToolUse.ID] = ev.ToolUse.Name
			in := string(ev.ToolUse.Input)
			lastTool.start(ev.ToolUse.ID, ev.ToolUse.Name, in)
			auditTrace.Start(ev.ToolUse.ID, ev.ToolUse.Name, ev.ToolUse.Input)
			pollDet.onToolUse(ev.ToolUse.ID, ev.ToolUse.Name, in)
			gateDet.onToolUse(ev.ToolUse.ID, ev.ToolUse.Name, in)
			rec(db.Activity{Kind: "tool_use", Tool: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID,
				Summary: ev.ToolUse.Name + " " + firstLine(in, 200), Detail: in})
		case harness.KindToolResult:
			if ev.ToolResult == nil {
				continue
			}
			intercept.TouchStatefulHeartbeat(ctx)
			flush()
			out := blocksText(ev.ToolResult.Content)
			lastTool.done(ev.ToolResult.ToolUseID)
			auditTrace.Complete(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError)
			rec(db.Activity{Kind: "tool_result", Tool: toolNames[ev.ToolResult.ToolUseID], ToolUseID: ev.ToolResult.ToolUseID,
				IsError: ev.ToolResult.IsError, Summary: firstLine(out, 200), Detail: out})
			if gRecs, sweepDetected := gateDet.onToolResultMulti(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError); len(gRecs) > 0 || sweepDetected {
				if gateHooks.RecordGateConstant != nil {
					for _, gRec := range gRecs {
						if fid, rerr := gateHooks.RecordGateConstant(gRec); rerr == nil && fid > 0 {
							rec(db.Activity{
								Kind:    "text",
								Summary: fmt.Sprintf("Recorded gate_constant fact #%d on %s%s (HTTP %d across %d probes)", fid, gRec.Host, gRec.Path, gRec.Status, gRec.SampleCount),
							})
						}
					}
				}
				if sweepDetected {
					cancelPoll(ErrSweepLoopDetected)
					return finalText, reason, ErrSweepLoopDetected
				}
			}
			if pollDet.onToolResult(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError) {
				cancelPoll(ErrPollLoopDetected)
				return finalText, reason, ErrPollLoopDetected
			}
		case harness.KindText:
			addDelta("text", ev.Text)
		case harness.KindThinking:
			addDelta("thinking", ev.Text)
		case harness.KindUsage:
			// live cumulative token usage (per model turn). Emitted as a non-rendered
			// "usage" activity carrying only the token fields; the UI uses the latest
			// one for a running session's live token count. Don't flush() here — the
			// buffered final-answer text must stay for the KindResult de-dup.
			if ev.Usage != nil {
				u := *ev.Usage
				lastUsage = &u
				rec(db.Activity{Kind: "usage",
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
			}
		case harness.KindResult:
			if ev.Terminal != nil {
				if ev.Terminal.Reason != harness.ReasonAbortedStreaming {
					sidequestion.Finish(ctx, ev.Terminal.Messages)
				}
				finalText = ev.Terminal.Text
				reason = ev.Terminal.Reason
				// the buffered tail text usually equals Terminal.Text (final answer);
				// drop it to avoid a duplicate record, the result row carries it.
				if tkind == "text" && strings.TrimSpace(tbuf.String()) == strings.TrimSpace(ev.Terminal.Text) {
					tbuf.Reset()
					tkind = ""
				}
				flush() // flush any trailing thinking / non-final text
				sum, detail := ev.Terminal.Text, ev.Terminal.Text
				terminalSummary := sum == "" || ev.Terminal.Reason == harness.ReasonAbortedTools || ev.Terminal.Reason == harness.ReasonAbortedStreaming
				if terminalSummary {
					sum, detail = terminalText(ctx, ev.Terminal, lastTool)
				}
				u := ev.Terminal.Usage // cumulative token usage for this session
				code, _, _, hasAbort := AbortReason(ctx)
				isErr := ev.Terminal.Err != nil && !(hasAbort && code == "operator_handoff")
				act := db.Activity{Kind: "result", IsError: isErr,
					Summary: firstLine(sum, 400), Detail: detail,
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens}
				if isErr {
					act = withLLMErrorMeta(act, ev.Terminal.Err)
				}
				if terminalSummary {
					act = withRunInterruptionMeta(ctx, act, ev.Terminal, lastTool)
				}
				rec(act)
				if ev.Terminal.Err != nil {
					rerr = ev.Terminal.Err
				}
			}
		}
	}
	flush() // safety: any unflushed text if the stream ended without KindResult
	return finalText, reason, rerr
}

// withLLMErrorMeta attaches the structured llm_error payload (kind, provider,
// profile, failover target, reset hints, raw body) to an error activity's
// metadata so the UI renders a status card instead of the raw provider blob.
func withLLMErrorMeta(a db.Activity, err error) db.Activity {
	info := LLMErrorInfoFor(err)
	if info == nil {
		return a
	}
	if blob, merr := json.Marshal(map[string]any{"llm_error": info}); merr == nil {
		a.Metadata = mergeMetaBlob(a.Metadata, blob)
	}
	return a
}

// mergeMetaBlob merges src's top-level keys into dst (both are metadata JSON
// objects), returning dst when src is empty or either side fails to parse.
func mergeMetaBlob(dst, src json.RawMessage) json.RawMessage {
	if len(src) == 0 {
		return dst
	}
	m := map[string]any{}
	if len(dst) > 0 {
		_ = json.Unmarshal(dst, &m)
	}
	var add map[string]any
	if json.Unmarshal(src, &add) != nil {
		return dst
	}
	for k, v := range add {
		m[k] = v
	}
	blob, err := json.Marshal(m)
	if err != nil {
		return dst
	}
	return blob
}

func activityWithUsage(activity db.Activity, usage *llm.Usage) db.Activity {
	if usage == nil {
		return activity
	}
	u := *usage
	activity.InputTokens = &u.InputTokens
	activity.OutputTokens = &u.OutputTokens
	activity.CacheReadTokens = &u.CacheReadTokens
	activity.CacheWriteTokens = &u.CacheWriteTokens
	return activity
}

// blocksText concatenates the text of a tool-result's content blocks.
func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

// firstLine returns a single-line, rune-capped preview for the summary column.
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

// Preserve the recorded session's visible messages, excluding thinking blocks.
// This is audit context; the judge receives only bounded, paired execution
// evidence selected from it, never assistant prose or thinking blocks.
func approvalHistory(messages []llm.Message) []db.InterceptContextEntry {
	var entries []db.InterceptContextEntry
	for _, message := range messages {
		for _, block := range message.Content {
			entry := db.InterceptContextEntry{Kind: string(message.Role)}
			switch block.Type {
			case llm.BlockText:
				entry.Text = block.Text
			case llm.BlockToolUse:
				entry.Kind, entry.Tool, entry.ToolUseID, entry.Text = "tool_use", block.Name, block.ID, string(block.Input)
			case llm.BlockToolResult:
				entry.Kind, entry.ToolUseID, entry.Text, entry.IsError = "tool_result", block.ToolUseID, blocksText(block.Content), block.IsError
			default:
				continue
			}
			entries = append(entries, entry)
		}
	}
	return entries
}
