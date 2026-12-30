package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/a2a"
	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/mcphttp"
)

// A2A (Agent2Agent) server: JSON-RPC 2.0 over HTTP at POST /api/a2a (behind
// the panel JWT via the /api/ mux), agent card at /.well-known/agent-card.json.
// Protocol v1.0 is primary; 0.3 method names and flat/kebab wire shapes are
// accepted when the client sends A2A-Version: 0.3 (or omits the header, per
// spec). Each A2A task maps to one threatx task (a2a_tasks table) created
// through the same launchTask path as spawn_task.

var (
	errA2ANotFound      = errors.New("task not found")
	errA2ANotCancelable = errors.New("task not cancelable")
)

// a2aBackend abstracts task persistence/execution for the RPC layer (tests
// substitute an in-memory fake).
type a2aBackend interface {
	create(ctx context.Context, prompt, contextID string) (*db.A2ATaskRecord, error)
	get(ctx context.Context, a2aID string) (*db.A2ATaskRecord, a2a.TaskView, error)
	list(ctx context.Context, contextID string, limit int) ([]a2a.TaskView, error)
	cancel(ctx context.Context, rec *db.A2ATaskRecord) (a2a.TaskView, error)
}

// a2aSubber is an optional backend capability: live activity wake-ups for SSE.
type a2aSubber interface {
	subscribe(threatxTaskID string) (<-chan db.Activity, func())
}

func (s *Server) a2aBackend() a2aBackend {
	if s.a2aBE != nil {
		return s.a2aBE
	}
	return &a2aProdBackend{s: s}
}

type a2aProdBackend struct{ s *Server }

func newA2AID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (p *a2aProdBackend) create(ctx context.Context, prompt, contextID string) (*db.A2ATaskRecord, error) {
	s := p.s
	if strings.TrimSpace(prompt) == "" {
		return nil, fmt.Errorf("message text is required")
	}
	t, err := s.m.CreateTaskWithOptions("A2A task", prompt, db.TaskCreateOptions{CompanyScopeByAgent: true})
	if err != nil {
		return nil, err
	}
	id := newA2AID()
	if contextID == "" {
		contextID = id
	}
	rec := &db.A2ATaskRecord{A2AID: id, ThreatXTaskID: t.ID, ContextID: contextID, Prompt: prompt}
	if err := s.m.pg.InsertA2ATask(*rec); err != nil {
		return nil, err
	}
	s.launchTask(t, "A2A task "+prompt, true)
	return rec, nil
}

func (p *a2aProdBackend) get(ctx context.Context, a2aID string) (*db.A2ATaskRecord, a2a.TaskView, error) {
	rec, err := p.s.m.pg.GetA2ATask(a2aID)
	if err != nil {
		return nil, a2a.TaskView{}, err
	}
	if rec == nil {
		return nil, a2a.TaskView{}, errA2ANotFound
	}
	v, err := p.view(rec)
	return rec, v, err
}

// view renders the current TaskView for a mapping.
func (p *a2aProdBackend) view(rec *db.A2ATaskRecord) (a2a.TaskView, error) {
	s := p.s
	v := a2a.TaskView{
		ID:        rec.A2AID,
		ThreatXID: rec.ThreatXTaskID,
		ContextID: rec.ContextID,
		Prompt:    rec.Prompt,
		State:     a2a.StateSubmitted,
	}
	terminal := ""
	if t, ok := s.m.Task(rec.ThreatXTaskID); ok {
		st := s.resolvedTaskStatus(t)
		v.State = a2aStateForThreatX(st)
		if isTerminalStatus(st) {
			terminal = st
			v.Summary = s.lastTaskSummary(t)
		}
	} else if n, err := strconv.ParseInt(rec.ThreatXTaskID, 10, 64); err == nil {
		if pt, err := s.m.pg.GetTask(n); err == nil && pt != nil {
			v.State = a2aStateForThreatX(pt.Status)
			if isTerminalStatus(pt.Status) {
				terminal = pt.Status
			}
		}
	}
	if rec.Canceled && terminal == "" {
		v.State = a2a.StateCanceled
	}
	return v, nil
}

// a2aStateForThreatX maps a threatx task status to the canonical A2A state.
func a2aStateForThreatX(st string) string {
	switch st {
	case "done":
		return a2a.StateCompleted
	case "failed", "timeout":
		return a2a.StateFailed
	case "paused":
		return a2a.StateInputRequired
	case "running":
		return a2a.StateWorking
	default: // created, queued, unknown
		return a2a.StateSubmitted
	}
}

// lastTaskSummary returns the most useful terminal text for a task: the last
// result activity summary, else the last activity summary at all.
func (s *Server) lastTaskSummary(t *Task) string {
	if t == nil || t.Store == nil {
		return ""
	}
	acts, _, err := t.Store.ActivityPage(db.ActivitySessionFilter{}, 0, 50)
	if err != nil {
		return ""
	}
	last := ""
	for _, a := range acts {
		if strings.TrimSpace(a.Summary) == "" {
			continue
		}
		last = a.Summary
		if a.Kind == "result" {
			return a.Summary
		}
	}
	return last
}

func (p *a2aProdBackend) list(ctx context.Context, contextID string, limit int) ([]a2a.TaskView, error) {
	recs, err := p.s.m.pg.ListA2ATasks(contextID, limit)
	if err != nil {
		return nil, err
	}
	out := make([]a2a.TaskView, 0, len(recs))
	for _, rec := range recs {
		if v, err := p.view(rec); err == nil {
			out = append(out, v)
		}
	}
	return out, nil
}

func (p *a2aProdBackend) cancel(ctx context.Context, rec *db.A2ATaskRecord) (a2a.TaskView, error) {
	s := p.s
	v, err := p.view(rec)
	if err != nil {
		return v, err
	}
	if a2a.IsTerminalState(v.State) {
		return v, errA2ANotCancelable
	}
	if !rec.Canceled {
		if t, ok := s.m.Task(rec.ThreatXTaskID); ok && s.resolvedTaskStatus(t) != "paused" {
			if _, err := s.applyTaskControl(t, "pause"); err != nil && !strings.Contains(err.Error(), "already paused") {
				return v, err
			}
		}
		if err := s.m.pg.MarkA2ATaskCanceled(rec.A2AID); err != nil {
			return v, err
		}
		rec.Canceled = true
	}
	return p.view(rec)
}

func (p *a2aProdBackend) subscribe(threatxTaskID string) (<-chan db.Activity, func()) {
	return p.s.engine.Broadcaster().Subscribe(threatxTaskID)
}

// --- JSON-RPC layer ---

type a2aRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type a2aMessageParams struct {
	Message a2a.Message `json:"message"`
}

type a2aIDParams struct {
	ID string `json:"id"`
}

type a2aListParams struct {
	ContextID string `json:"contextId"`
	PageSize  int    `json:"pageSize"`
}

func a2aVersionOf(r *http.Request) string {
	v := strings.TrimSpace(r.Header.Get("A2A-Version"))
	if v == "" {
		return a2a.Version03 // spec: empty means 0.3
	}
	return v
}

func writeRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0", "id": id, "result": result,
	})
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": msg},
	})
}

// wrapTaskResult shapes a task result for the negotiated version: v1.0 wraps
// in {"task": ...}, 0.3 returns the flat task object.
func wrapTaskResult(taskObj map[string]any, version string) any {
	if version == a2a.Version1 {
		return map[string]any{"task": taskObj}
	}
	return taskObj
}

// a2aRPC is the POST /api/a2a JSON-RPC endpoint (JWT via the /api/ mux).
func (s *Server) a2aRPC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeRPCError(w, nil, -32600, "POST required")
		return
	}
	version := a2aVersionOf(r)
	if version != a2a.Version1 && version != a2a.Version03 {
		writeRPCError(w, nil, a2a.ErrCodeVersionNotSupported, "unsupported A2A version: "+version)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		writeRPCError(w, nil, -32700, "parse error")
		return
	}
	var req a2aRPCRequest
	if err := json.Unmarshal(body, &req); err != nil || req.Method == "" {
		writeRPCError(w, req.ID, -32700, "parse error: invalid request")
		return
	}
	be := s.a2aBackend()
	streaming := false
	switch req.Method {
	case "SendStreamingMessage", "message/stream",
		"SubscribeToTask", "tasks/resubscribe":
		streaming = true
	}
	if streaming {
		s.a2aStream(w, r, be, req, version)
		return
	}
	result, rpcErr := s.a2aDispatch(r.Context(), be, req, version)
	if rpcErr != nil {
		writeRPCError(w, req.ID, rpcErr.code, rpcErr.msg)
		return
	}
	writeRPCResult(w, req.ID, result)
}

type a2aRPCError struct {
	code int
	msg  string
}

func (e *a2aRPCError) Error() string { return e.msg }

func rpcErr(code int, msg string) *a2aRPCError { return &a2aRPCError{code, msg} }

func (s *Server) a2aDispatch(ctx context.Context, be a2aBackend, req a2aRPCRequest, version string) (any, *a2aRPCError) {
	switch req.Method {
	case "SendMessage", "message/send":
		var p a2aMessageParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, rpcErr(-32602, "invalid params: "+err.Error())
		}
		text := a2a.MessageText(p.Message.Parts)
		rec, err := be.create(ctx, text, p.Message.ContextID)
		if err != nil {
			return nil, rpcErr(-32602, err.Error())
		}
		_, v, err := be.get(ctx, rec.A2AID)
		if err != nil {
			return nil, rpcErr(-32003, err.Error())
		}
		return wrapTaskResult(a2a.RenderTask(v, version), version), nil
	case "GetTask", "tasks/get":
		var p a2aIDParams
		_ = json.Unmarshal(req.Params, &p)
		_, v, err := be.get(ctx, p.ID)
		if errors.Is(err, errA2ANotFound) {
			return nil, rpcErr(a2a.ErrCodeTaskNotFound, "task not found: "+p.ID)
		}
		if err != nil {
			return nil, rpcErr(-32603, err.Error())
		}
		return wrapTaskResult(a2a.RenderTask(v, version), version), nil
	case "CancelTask", "tasks/cancel":
		var p a2aIDParams
		_ = json.Unmarshal(req.Params, &p)
		rec, _, err := be.get(ctx, p.ID)
		if errors.Is(err, errA2ANotFound) {
			return nil, rpcErr(a2a.ErrCodeTaskNotFound, "task not found: "+p.ID)
		}
		if err != nil {
			return nil, rpcErr(-32603, err.Error())
		}
		v, err := be.cancel(ctx, rec)
		if errors.Is(err, errA2ANotCancelable) {
			return nil, rpcErr(a2a.ErrCodeTaskNotCancelable, "task not cancelable: "+p.ID)
		}
		if err != nil {
			return nil, rpcErr(-32603, err.Error())
		}
		return wrapTaskResult(a2a.RenderTask(v, version), version), nil
	case "ListTasks", "tasks/list":
		var p a2aListParams
		_ = json.Unmarshal(req.Params, &p)
		limit := p.PageSize
		if limit <= 0 {
			limit = 50
		}
		views, err := be.list(ctx, p.ContextID, limit)
		if err != nil {
			return nil, rpcErr(-32603, err.Error())
		}
		tasks := make([]any, 0, len(views))
		for _, v := range views {
			tasks = append(tasks, a2a.RenderTask(v, version))
		}
		return map[string]any{"tasks": tasks}, nil
	case "GetExtendedAgentCard", "agent/getAuthenticatedExtendedCard":
		return nil, rpcErr(-32007, "extended agent card not configured")
	}
	return nil, rpcErr(-32601, "method not found: "+req.Method)
}

// a2aStream serves SendStreamingMessage / SubscribeToTask as SSE: an initial
// task event, then status updates (activity-driven, deduplicated), an
// artifact update on completion, and close at any terminal state.
func (s *Server) a2aStream(w http.ResponseWriter, r *http.Request, be a2aBackend, req a2aRPCRequest, version string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeRPCError(w, req.ID, -32603, "streaming unsupported")
		return
	}
	var rec *db.A2ATaskRecord
	var err error
	switch req.Method {
	case "SendStreamingMessage", "message/stream":
		var p a2aMessageParams
		if jerr := json.Unmarshal(req.Params, &p); jerr != nil {
			writeRPCError(w, req.ID, -32602, "invalid params: "+jerr.Error())
			return
		}
		rec, err = be.create(r.Context(), a2a.MessageText(p.Message.Parts), p.Message.ContextID)
	default: // SubscribeToTask / tasks/resubscribe
		var p a2aIDParams
		_ = json.Unmarshal(req.Params, &p)
		rec, _, err = be.get(r.Context(), p.ID)
		if errors.Is(err, errA2ANotFound) {
			writeRPCError(w, req.ID, a2a.ErrCodeTaskNotFound, "task not found: "+p.ID)
			return
		}
	}
	if err != nil {
		writeRPCError(w, req.ID, -32602, err.Error())
		return
	}
	_, initial, err := be.get(r.Context(), rec.A2AID)
	if err != nil {
		writeRPCError(w, req.ID, -32603, err.Error())
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	var wake <-chan db.Activity
	var unsub func()
	if sub, ok := be.(a2aSubber); ok {
		wake, unsub = sub.subscribe(rec.ThreatXTaskID)
		defer unsub()
	}
	send := func(result any) {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		if len(req.ID) == 0 {
			b, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": nil, "result": result})
		}
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	emitTask := func(v a2a.TaskView) { send(wrapTaskResult(a2a.RenderTask(v, version), version)) }
	emitStatus := func(v a2a.TaskView, final bool) {
		status := map[string]any{"state": a2a.StateForVersion(v.State, version)}
		if v.Summary != "" {
			status["message"] = a2a.RenderMessage(a2a.Message{
				ID: v.ID + "-status", Role: "agent", Parts: []a2a.Part{{Text: v.Summary}},
			}, version)
		}
		if version == a2a.Version1 {
			send(map[string]any{"statusUpdate": map[string]any{
				"taskId": v.ID, "contextId": v.ContextID, "status": status,
			}})
			return
		}
		send(map[string]any{
			"kind": "status-update", "taskId": v.ID, "contextId": v.ContextID,
			"status": status, "final": final,
		})
	}
	emitArtifact := func(v a2a.TaskView) {
		art := map[string]any{
			"artifactId": v.ID + "-result",
			"name":       "result",
			"parts":      []any{map[string]any{"text": v.Summary}},
		}
		if version == a2a.Version1 {
			send(map[string]any{"artifactUpdate": map[string]any{
				"taskId": v.ID, "contextId": v.ContextID, "artifact": art, "lastChunk": true,
			}})
			return
		}
		send(map[string]any{
			"kind": "artifact-update", "taskId": v.ID, "contextId": v.ContextID,
			"artifact": art, "lastChunk": true,
		})
	}

	emitTask(initial)
	if a2a.IsTerminalState(initial.State) {
		if initial.Summary != "" {
			emitArtifact(initial)
		}
		return
	}
	lastKey := initial.State + "\x00" + initial.Summary
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-ticker.C:
		}
		_, v, err := be.get(ctx, rec.A2AID)
		if err != nil {
			return
		}
		key := v.State + "\x00" + v.Summary
		if a2a.IsTerminalState(v.State) {
			if v.Summary != "" {
				emitArtifact(v)
			}
			emitStatus(v, true)
			return
		}
		if key != lastKey {
			lastKey = key
			emitStatus(v, false)
		}
	}
}

// --- worker tool bridge (agent.SetA2ASendHook) ---

// a2aGuardedClient applies the MCP client's dial policy to outbound A2A peers:
// loopback, link-local (including the cloud metadata endpoints), unspecified
// and multicast addresses are refused before a connection is made, so DNS
// rebinding and redirects are covered too. THREATX_A2A_ALLOW_LOCAL=1 exempts
// loopback only, for a peer running on the same host. RFC1918 peers stay
// reachable: an agent on an engagement network is a normal deployment.
func a2aGuardedClient() *http.Client {
	t, ok := http.DefaultTransport.(*http.Transport)
	if ok {
		t = t.Clone()
	} else {
		t = &http.Transport{}
	}
	// With an environment proxy the dial hook would see the proxy address, not
	// the peer, and could not enforce the guard.
	t.Proxy = nil
	t.DialContext = (&net.Dialer{
		Timeout: 10 * time.Second,
		Control: mcphttp.DialControl("THREATX_A2A_ALLOW_LOCAL", "a2a"),
	}).DialContext
	return &http.Client{Transport: t}
}

// a2aSendHook backs the worker's a2a_send tool: empty URL stays in-process
// (threatx task via the same backend), a URL dials that agent with the A2A
// client (bearer from THREATX_A2A_TOKEN).
func (s *Server) a2aSendHook(ctx context.Context, in agent.A2ASendInput) (agent.A2ASendResult, error) {
	if strings.TrimSpace(in.Message) == "" {
		return agent.A2ASendResult{}, fmt.Errorf("message is required")
	}
	if in.URL != "" {
		cl, err := a2a.DiscoverWithClient(ctx, in.URL, os.Getenv("THREATX_A2A_TOKEN"), "", a2aGuardedClient())
		if err != nil {
			return agent.A2ASendResult{}, err
		}
		msg := a2a.Message{
			ID: newA2AID(), Role: "user", ContextID: in.ContextID, TaskID: in.TaskID,
			Parts: []a2a.Part{{Text: in.Message}},
		}
		var task *a2a.Task
		if in.Wait {
			var lastText string
			err = cl.SendStreaming(ctx, msg, func(ev a2a.StreamEvent) error {
				if ev.Task != nil {
					task = ev.Task
				}
				if ev.Text != "" {
					lastText = ev.Text
				}
				return nil
			})
			if err != nil {
				return agent.A2ASendResult{}, err
			}
			if task == nil && lastText != "" {
				return agent.A2ASendResult{State: a2a.StateCompleted, Summary: lastText}, nil
			}
		} else {
			task, err = cl.Send(ctx, msg)
			if err != nil {
				return agent.A2ASendResult{}, err
			}
		}
		if task == nil {
			return agent.A2ASendResult{}, fmt.Errorf("a2a peer returned no task")
		}
		var arts []agent.A2AArtifact
		for _, art := range task.Artifacts {
			for _, p := range art.Part {
				if len(p.Data) > 0 {
					arts = append(arts, agent.A2AArtifact{Name: art.Name, Data: p.Data})
				}
			}
		}
		return agent.A2ASendResult{
			TaskID: task.ID, ContextID: task.ContextID,
			State: task.Status.State, Summary: a2aTaskText(task), Artifacts: arts,
		}, nil
	}
	be := s.a2aBackend()
	rec, err := be.create(ctx, in.Message, in.ContextID)
	if err != nil {
		return agent.A2ASendResult{}, err
	}
	_, v, err := be.get(ctx, rec.A2AID)
	if err != nil {
		return agent.A2ASendResult{}, err
	}
	if in.Wait {
		for !a2a.IsTerminalState(v.State) {
			select {
			case <-ctx.Done():
				return agent.A2ASendResult{TaskID: v.ID, ContextID: v.ContextID, State: v.State, Summary: v.Summary}, ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
			if _, nv, gerr := be.get(ctx, rec.A2AID); gerr == nil {
				v = nv
			}
		}
	}
	return agent.A2ASendResult{TaskID: v.ID, ThreatXTaskID: v.ThreatXID, ContextID: v.ContextID, State: v.State, Summary: v.Summary}, nil
}

// a2aTaskText extracts the best human text from a normalized task.
func a2aTaskText(t *a2a.Task) string {
	if t == nil {
		return ""
	}
	if t.Status.Message != nil {
		if s := a2a.MessageText(t.Status.Message.Parts); s != "" {
			return s
		}
	}
	for i := len(t.Artifacts) - 1; i >= 0; i-- {
		if s := a2a.MessageText(t.Artifacts[i].Part); s != "" {
			return s
		}
	}
	for i := len(t.History) - 1; i >= 0; i-- {
		if t.History[i].Role == "agent" {
			if s := a2a.MessageText(t.History[i].Parts); s != "" {
				return s
			}
		}
	}
	return ""
}
