package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm/cursorproto"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

const cursorUsableModelsPath = "/agent.v1.AgentService/GetUsableModels"

type cursorProvider struct {
	cfg   Config
	toks  *cursorTokenSource
	base  string
	exec  CursorMCPExec
}

// DefaultCursorModels are suggested when live model discovery is unavailable.
var DefaultCursorModels = []string{"default", "composer-2.5", "composer-2.5-fast"}

// FetchCursorModels queries Cursor's GetUsableModels RPC (best-effort).
func FetchCursorModels(ctx context.Context, client *http.Client, baseURL, bearer string) ([]string, error) {
	base := normalizeCursorBaseURL(baseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+cursorUsableModelsPath, strings.NewReader("{}"))
	if err != nil {
		return nil, err
	}
	for k, v := range cursorClientHeaders(bearer, false) {
		req.Header.Set(k, v)
	}
	req.Header.Set("content-type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, classifyConnectHTTPError(resp.StatusCode, nil)
	}
	var wire struct {
		Models []struct {
			ModelId        string `json:"modelId"`
			DisplayModelId string `json:"displayModelId"`
			DisplayName    string `json:"displayName"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&wire); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(wire.Models))
	seen := map[string]struct{}{}
	for _, m := range wire.Models {
		id := strings.TrimSpace(m.DisplayModelId)
		if id == "" {
			id = strings.TrimSpace(m.ModelId)
		}
		if id == "" {
			id = strings.TrimSpace(m.DisplayName)
		}
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	if len(out) == 0 {
		return append([]string(nil), DefaultCursorModels...), nil
	}
	return out, nil
}

func newCursorProvider(cfg Config) (Provider, error) {
	cred, err := parseCursorOAuthCredential(cfg.APIKey)
	if err != nil {
		return nil, err
	}
	plain := cred.RawJSON
	ts := &cursorTokenSource{
		cred:     cred,
		client:   cfg.HTTPClient,
		baseURL:  normalizeCursorBaseURL(cfg.BaseURL),
		persist:  cfg.CursorOAuthPersist,
		plainRef: &plain,
	}
	return &cursorProvider{
		cfg:  cfg,
		toks: ts,
		base: normalizeCursorBaseURL(cfg.BaseURL),
		exec: cfg.CursorMCPExec,
	}, nil
}

func (p *cursorProvider) Stream(ctx context.Context, req CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		if p.cfg.limiter != nil {
			if err := p.cfg.limiter.Wait(ctx); err != nil {
				yield(StreamEvent{}, err)
				return
			}
		}
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		var lastErr error
		for attempt := 0; attempt <= p.cfg.retries(); attempt++ {
			if attempt > 0 {
				select {
				case <-runCtx.Done():
					yield(StreamEvent{}, runCtx.Err())
					return
				case <-ctxDoneTimer(runCtx, p.cfg.retryDelay(attempt-1)):
				}
			}
			err := p.streamOnce(runCtx, req, yield)
			if err == nil {
				return
			}
			if isCursorUnauthorized(err) {
				if _, refErr := p.toks.invalidateAndRetry(runCtx); refErr == nil && attempt < p.cfg.retries()+1 {
					continue
				}
			}
			lastErr = err
			if !retryableCursorError(err) || attempt == p.cfg.retries() {
				yield(StreamEvent{}, err)
				return
			}
		}
		if lastErr != nil {
			yield(StreamEvent{}, lastErr)
		}
	}
}

func (p *cursorProvider) Complete(ctx context.Context, req CompletionRequest) (Message, string, Usage, error) {
	acc := NewAccumulator()
	var usage Usage
	stop := "end_turn"
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return Message{}, "", usage, err
		}
		acc.Add(ev)
		if ev.Type == SEMessageDelta {
			stop = ev.StopReason
			usage = ev.Usage
		}
	}
	msg := acc.Message()
	if acc.StopReason != "" {
		stop = acc.StopReason
	}
	if stop == "" {
		stop = stopReasonFromMessage(msg)
	}
	return msg, stop, usage, nil
}

func (p *cursorProvider) streamOnce(ctx context.Context, req CompletionRequest, yield func(StreamEvent, error) bool) error {
	token, err := p.toks.accessToken(ctx)
	if err != nil {
		return err
	}
	requestBytes, err := buildCursorRunRequest(p.cfg, req)
	if err != nil {
		return err
	}
	headers := cursorClientHeaders(token, true)
	requestID := uuid.NewString()
	run := newCursorHTTP1Run(p.cfg.HTTPClient, p.base, headers, requestID)
	decoder := connectFrameDecoder{}
	var streamErr error
	var sawTurnEnd bool
	var usage Usage
	toolArgs := map[string]*strings.Builder{}
	var streamMu sync.Mutex
	done := make(chan struct{})
	var closed bool
	var endOnce sync.Once
	closeDone := func() {
		endOnce.Do(func() { close(done) })
	}

	sendExec := func(exec *cursorproto.ExecServerMessage) error {
		if exec.GetMcpArgs() == nil {
			return nil
		}
		args := exec.GetMcpArgs()
		argsJSON := mcpArgsJSON(args)
		resultText, isErr, execErr := p.answerMCP(ctx, req, args.ToolCallId, args.ToolName, argsJSON)
		if execErr != nil {
			return execErr
		}
		client := &cursorproto.AgentClientMessage{
			Message: &cursorproto.AgentClientMessage_ExecClientMessage{
				ExecClientMessage: &cursorproto.ExecClientMessage{
					Id:     exec.Id,
					ExecId: exec.ExecId,
					Message: &cursorproto.ExecClientMessage_McpResult{
						McpResult: cursorMCPResult(resultText, isErr),
					},
				},
			},
		}
		run.write(frameConnectMessage(mustMarshalProto(client), 0))
		return nil
	}

	run.start(ctx, func(chunk []byte) {
		streamMu.Lock()
		defer streamMu.Unlock()
		if closed {
			return
		}
		for _, fr := range decoder.append(chunk) {
			if fr.flags&connectEndStreamFlag != 0 {
				streamErr = fmt.Errorf("llm: %s", formatConnectEndStreamError(fr.payload))
				closed = true
				closeDone()
				return
			}
			var srv cursorproto.AgentServerMessage
			if err := proto.Unmarshal(fr.payload, &srv); err != nil {
				streamErr = fmt.Errorf("llm/cursor: decode server message: %w", err)
				closed = true
				closeDone()
				return
			}
			if upd := srv.GetInteractionUpdate(); upd != nil {
				events, u, stop, turnEnd := cursorInteractionEvents(upd, toolArgs)
				usage.MergeEcho(u)
				if turnEnd {
					sawTurnEnd = true
				}
				for _, ev := range events {
					if !yield(ev, nil) {
						streamErr = ctx.Err()
						closed = true
						closeDone()
						return
					}
				}
				if stop != "" {
					if !yield(StreamEvent{Type: SEMessageDelta, StopReason: stop, Usage: usage}, nil) {
						streamErr = ctx.Err()
						closed = true
						closeDone()
						return
					}
				}
				if turnEnd {
					closed = true
					closeDone()
					return
				}
			}
			if exec := srv.GetExecServerMessage(); exec != nil {
				ex := exec
				streamMu.Unlock()
				err := sendExec(ex)
				streamMu.Lock()
				if err != nil {
					streamErr = err
					closed = true
					closeDone()
					return
				}
			}
		}
	}, func() {
		streamMu.Lock()
		if !closed {
			closed = true
			closeDone()
		}
		streamMu.Unlock()
	}, func(err error) {
		streamMu.Lock()
		streamErr = err
		if !closed {
			closed = true
			closeDone()
		}
		streamMu.Unlock()
	})

	run.write(frameConnectMessage(requestBytes, 0))

	select {
	case <-ctx.Done():
		run.close()
		return ctx.Err()
	case <-done:
	}
	run.close()
	if streamErr != nil {
		if isCursorUnauthorized(streamErr) {
			if _, refErr := p.toks.invalidateAndRetry(ctx); refErr == nil {
				return fmt.Errorf("llm/cursor: unauthorized (401)")
			}
		}
		return streamErr
	}
	if !yield(StreamEvent{Type: SEMessageStop, Usage: usage}, nil) {
		return ctx.Err()
	}
	if !sawTurnEnd && usage.OutputTokens == 0 && usage.InputTokens == 0 {
		// best-effort: leave usage empty without failing
	}
	return nil
}

func (p *cursorProvider) answerMCP(ctx context.Context, req CompletionRequest, toolCallID, toolName string, argsJSON []byte) (string, bool, error) {
	if p.exec != nil {
		return p.exec(ctx, toolCallID, toolName, argsJSON)
	}
	if text, isErr, ok := cursorToolResultInHistory(req.Messages, toolCallID); ok {
		return text, isErr, nil
	}
	return `{"error":"mcp execution not configured"}`, true, nil
}

func cursorToolResultInHistory(messages []Message, toolCallID string) (string, bool, bool) {
	for _, m := range messages {
		for _, b := range m.Content {
			if b.Type == BlockToolResult && b.ToolUseID == toolCallID {
				return cursorToolResultText(b), b.IsError, true
			}
		}
	}
	return "", false, false
}

func cursorMCPResult(text string, isError bool) *cursorproto.McpResult {
	return &cursorproto.McpResult{
		Result: &cursorproto.McpResult_Success{
			Success: &cursorproto.McpSuccess{
				Content: []*cursorproto.McpToolResultContentItem{
					{Content: &cursorproto.McpToolResultContentItem_Text{Text: &cursorproto.McpTextContent{Text: text}}},
				},
				IsError: isError,
			},
		},
	}
}

func mcpArgsJSON(args *cursorproto.McpArgs) []byte {
	if len(args.Args) == 0 {
		return []byte("{}")
	}
	m := make(map[string]json.RawMessage, len(args.Args))
	for k, v := range args.Args {
		m[k] = json.RawMessage(v)
	}
	b, _ := json.Marshal(m)
	return b
}

func cursorInteractionEvents(upd *cursorproto.InteractionUpdate, toolArgs map[string]*strings.Builder) ([]StreamEvent, Usage, string, bool) {
	var out []StreamEvent
	var usage Usage
	var stop string
	var turnEnd bool
	switch m := upd.Message.(type) {
	case *cursorproto.InteractionUpdate_TextDelta:
		if t := m.TextDelta.GetText(); t != "" {
			out = append(out, StreamEvent{Type: SETextDelta, Text: t})
		}
	case *cursorproto.InteractionUpdate_ThinkingDelta:
		if t := m.ThinkingDelta.GetText(); t != "" {
			out = append(out, StreamEvent{Type: SEThinkingDelta, Text: t})
		}
	case *cursorproto.InteractionUpdate_ToolCallStarted:
		call := m.ToolCallStarted
		name, toolID := cursorToolCallMeta(call.GetToolCall())
		if name != "" {
			out = append(out, StreamEvent{Type: SEToolUseStart, ToolID: toolID, ToolName: name})
			if toolID == "" {
				toolID = call.GetCallId()
			}
			toolArgs[toolID] = &strings.Builder{}
		}
	case *cursorproto.InteractionUpdate_ToolCallDelta, *cursorproto.InteractionUpdate_PartialToolCall:
		var callID, delta string
		switch d := upd.Message.(type) {
		case *cursorproto.InteractionUpdate_ToolCallDelta:
			callID = d.ToolCallDelta.GetCallId()
			delta = cursorToolDeltaJSON(d.ToolCallDelta.GetToolCallDelta())
		case *cursorproto.InteractionUpdate_PartialToolCall:
			callID = d.PartialToolCall.GetCallId()
			delta = d.PartialToolCall.GetArgsTextDelta()
		}
		if b := toolArgs[callID]; b != nil && delta != "" {
			b.WriteString(delta)
			out = append(out, StreamEvent{Type: SEToolInputJSON, Text: delta})
		}
	case *cursorproto.InteractionUpdate_TurnEnded:
		turnEnd = true
		u := m.TurnEnded
		usage.InputTokens = int(u.GetInputTokens())
		usage.OutputTokens = int(u.GetOutputTokens())
		usage.CacheReadTokens = int(u.GetCacheReadTokens())
		usage.CacheWriteTokens = int(u.GetCacheWriteTokens())
		stop = stopReasonToolsOrEnd(toolArgs)
	default:
	}
	return out, usage, stop, turnEnd
}

func stopReasonToolsOrEnd(toolArgs map[string]*strings.Builder) string {
	if len(toolArgs) > 0 {
		return "tool_use"
	}
	return "end_turn"
}

func cursorToolCallMeta(call *cursorproto.ToolCall) (name, id string) {
	if call == nil {
		return "", ""
	}
	if mcp := call.GetMcpToolCall(); mcp != nil && mcp.Args != nil {
		return mcp.Args.ToolName, mcp.Args.ToolCallId
	}
	return "", ""
}

func cursorToolDeltaJSON(delta *cursorproto.ToolCallDelta) string {
	if delta == nil {
		return ""
	}
	// partial args live in nested fields; best-effort empty when unknown
	return ""
}

func stopReasonFromMessage(msg Message) string {
	for _, b := range msg.Content {
		if b.Type == BlockToolUse {
			return "tool_use"
		}
	}
	return "end_turn"
}

func retryableCursorError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "(429)") || strings.Contains(msg, "(500)") || strings.Contains(msg, "(502)") || strings.Contains(msg, "(503)") || strings.Contains(msg, "retry request")
}

func isCursorUnauthorized(err error) bool {
	return err != nil && strings.Contains(err.Error(), "(401)")
}

func ctxDoneTimer(ctx context.Context, d time.Duration) <-chan struct{} {
	ch := make(chan struct{})
	t := time.NewTimer(d)
	go func() {
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
			close(ch)
		}
	}()
	return ch
}