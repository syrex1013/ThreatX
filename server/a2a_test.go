package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/syrex1013/ThreatX/a2a"
	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/db"
)

// fakeA2ABackend is an in-memory a2aBackend: tasks start working and flip to
// completed (with a summary) after flipAfter gets, so streaming terminates.
type fakeA2ABackend struct {
	mu        sync.Mutex
	seq       int
	recs      map[string]*db.A2ATaskRecord
	views     map[string]a2a.TaskView
	gets      map[string]int
	flipAfter int
}

func newFakeA2A() *fakeA2ABackend {
	return &fakeA2ABackend{
		recs: map[string]*db.A2ATaskRecord{}, views: map[string]a2a.TaskView{},
		gets: map[string]int{}, flipAfter: 1000,
	}
}

func (f *fakeA2ABackend) create(ctx context.Context, prompt, contextID string) (*db.A2ATaskRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	id := fmt.Sprintf("a2a-%d", f.seq)
	if contextID == "" {
		contextID = id
	}
	rec := &db.A2ATaskRecord{A2AID: id, ThreatXTaskID: fmt.Sprintf("%d", 100+f.seq), ContextID: contextID, Prompt: prompt}
	f.recs[id] = rec
	f.views[id] = a2a.TaskView{ID: id, ThreatXID: rec.ThreatXTaskID, ContextID: contextID, Prompt: prompt, State: a2a.StateWorking}
	return rec, nil
}

func (f *fakeA2ABackend) get(ctx context.Context, a2aID string) (*db.A2ATaskRecord, a2a.TaskView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.recs[a2aID]
	if !ok {
		return nil, a2a.TaskView{}, errA2ANotFound
	}
	f.gets[a2aID]++
	v := f.views[a2aID]
	if v.State == a2a.StateWorking && f.gets[a2aID] > f.flipAfter {
		v.State = a2a.StateCompleted
		v.Summary = "fake result for: " + v.Prompt
		f.views[a2aID] = v
	}
	return rec, v, nil
}

func (f *fakeA2ABackend) list(ctx context.Context, contextID string, limit int) ([]a2a.TaskView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []a2a.TaskView
	for _, v := range f.views {
		if contextID == "" || v.ContextID == contextID {
			out = append(out, v)
		}
	}
	return out, nil
}

func (f *fakeA2ABackend) cancel(ctx context.Context, rec *db.A2ATaskRecord) (a2a.TaskView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.views[rec.A2AID]
	if a2a.IsTerminalState(v.State) {
		return v, errA2ANotCancelable
	}
	v.State = a2a.StateCanceled
	f.views[rec.A2AID] = v
	rec.Canceled = true
	return v, nil
}

func a2aTestServer() (*Server, *fakeA2ABackend) {
	f := newFakeA2A()
	return &Server{a2aBE: f}, f
}

func callRPC(t *testing.T, s *Server, version, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/a2a", strings.NewReader(body))
	if version != "" {
		req.Header.Set("A2A-Version", version)
	}
	rec := httptest.NewRecorder()
	s.a2aRPC(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("rpc response not json: %v (%s)", err, rec.Body.String())
	}
	return rec.Code, out
}

func TestA2ARPCSendGetCancelV1(t *testing.T) {
	s, _ := a2aTestServer()
	_, out := callRPC(t, s, "1.0", `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","contextId":"ctx9","parts":[{"text":"scan example.com"}]}}}`)
	task, ok := out["result"].(map[string]any)["task"].(map[string]any)
	if !ok {
		t.Fatalf("v1 send result = %v", out)
	}
	if task["id"] != "a2a-1" || task["contextId"] != "ctx9" {
		t.Fatalf("task = %v", task)
	}
	st := task["status"].(map[string]any)
	if st["state"] != "TASK_STATE_WORKING" {
		t.Fatalf("state = %v", st["state"])
	}

	_, out = callRPC(t, s, "1.0", `{"jsonrpc":"2.0","id":2,"method":"GetTask","params":{"id":"a2a-1"}}`)
	if out["error"] != nil {
		t.Fatalf("get errored: %v", out)
	}

	_, out = callRPC(t, s, "1.0", `{"jsonrpc":"2.0","id":3,"method":"GetTask","params":{"id":"missing"}}`)
	errObj := out["error"].(map[string]any)
	if errObj["code"] != float64(-32001) {
		t.Fatalf("missing task error = %v", errObj)
	}

	_, out = callRPC(t, s, "1.0", `{"jsonrpc":"2.0","id":4,"method":"CancelTask","params":{"id":"a2a-1"}}`)
	task = out["result"].(map[string]any)["task"].(map[string]any)
	if task["status"].(map[string]any)["state"] != "TASK_STATE_CANCELED" {
		t.Fatalf("cancel result = %v", task)
	}

	_, out = callRPC(t, s, "1.0", `{"jsonrpc":"2.0","id":5,"method":"CancelTask","params":{"id":"a2a-1"}}`)
	errObj = out["error"].(map[string]any)
	if errObj["code"] != float64(-32002) {
		t.Fatalf("re-cancel error = %v", errObj)
	}

	_, out = callRPC(t, s, "1.0", `{"jsonrpc":"2.0","id":6,"method":"Bogus","params":{}}`)
	errObj = out["error"].(map[string]any)
	if errObj["code"] != float64(-32601) {
		t.Fatalf("unknown method error = %v", errObj)
	}
}

func TestA2ARPC03FlatShape(t *testing.T) {
	s, _ := a2aTestServer()
	// No A2A-Version header => 0.3 per spec.
	_, out := callRPC(t, s, "", `{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"messageId":"m1","role":"user","parts":[{"kind":"text","text":"hi"}]}}}`)
	res := out["result"].(map[string]any)
	if res["kind"] != "task" {
		t.Fatalf("0.3 result = %v", res)
	}
	if res["status"].(map[string]any)["state"] != "working" {
		t.Fatalf("0.3 state = %v", res["status"])
	}
	if _, wrapped := res["task"]; wrapped {
		t.Fatalf("0.3 result must be flat: %v", res)
	}
}

func TestA2AStreamingClosesTerminal(t *testing.T) {
	s, f := a2aTestServer()
	f.flipAfter = 3
	req := httptest.NewRequest(http.MethodPost, "/api/a2a",
		strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"SendStreamingMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"stream me"}]}}}`))
	req.Header.Set("A2A-Version", "1.0")
	rec := httptest.NewRecorder()
	s.a2aRPC(rec, req) // blocks until terminal, like a real SSE client read loop
	body := rec.Body.String()
	if !strings.Contains(body, `"task"`) {
		t.Fatalf("no initial task event:\n%s", body)
	}
	if !strings.Contains(body, "TASK_STATE_COMPLETED") {
		t.Fatalf("no terminal status event:\n%s", body)
	}
	if !strings.Contains(body, "artifactUpdate") || !strings.Contains(body, "fake result") {
		t.Fatalf("no artifact event:\n%s", body)
	}
}

func TestA2AClientServerRoundTrip(t *testing.T) {
	s, f := a2aTestServer()
	f.flipAfter = 3
	srv := httptest.NewServer(http.HandlerFunc(s.a2aRPC))
	defer srv.Close()
	ctx := context.Background()
	cl := &a2a.Client{RPCURL: srv.URL, Version: a2a.Version1, HTTP: srv.Client()}
	task, err := cl.Send(ctx, a2a.Message{ID: "m1", Role: "user", ContextID: "rt", Parts: []a2a.Part{{Text: "round trip"}}})
	if err != nil {
		t.Fatal(err)
	}
	if task.Status.State != a2a.StateWorking {
		t.Fatalf("round-trip task = %+v", task)
	}
	// Worker-tool hook against the same backend (two-agent delegation path).
	res, err := s.a2aSendHook(ctx, agent.A2ASendInput{Message: "delegated work", Wait: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != a2a.StateCompleted || !strings.Contains(res.Summary, "delegated work") {
		t.Fatalf("hook result = %+v", res)
	}
	if res.ThreatXTaskID == "" {
		t.Fatalf("hook result missing threatx id: %+v", res)
	}
}

// An outbound A2A peer is dialled through the internal-address guard: the cloud
// metadata endpoint is refused before a connection is attempted, so a
// prompt-injected a2a_send cannot exfiltrate instance credentials.
func TestA2ASendHookRefusesMetadataAddress(t *testing.T) {
	t.Setenv("THREATX_A2A_ALLOW_LOCAL", "")
	s := &Server{}
	_, err := s.a2aSendHook(context.Background(), agent.A2ASendInput{
		URL:     "http://169.254.169.254/latest/meta-data/",
		Message: "read the metadata",
	})
	if err == nil {
		t.Fatal("a2a_send to the metadata endpoint must fail")
	}
	if !strings.Contains(err.Error(), "refusing to dial") {
		t.Fatalf("err = %v, want the dial guard refusal", err)
	}
}
