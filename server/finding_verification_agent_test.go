package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/intercept"
)

func newVerifyServer(t *testing.T) (*Server, int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}},
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	if err := s.seedFindingVerifier(); err != nil {
		t.Fatal(err)
	}
	fid, err := pg.AddFinding(0, 0, "sqli", "verify test", "high", "summary", "original evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_verify_runs WHERE finding_id=$1)`, fid)
		_, _ = pg.DeleteFinding(fid)
		pg.Close()
	})
	return s, fid
}

func startVerifyRun(t *testing.T, s *Server, fid int64) int64 {
	t.Helper()
	run, conv, created, err := s.m.pg.CreateFindingVerifyRun(t.Context(), fid, "")
	if err != nil || !created || conv == nil {
		t.Fatalf("create run=%+v conv=%v created=%t err=%v", run, conv, created, err)
	}
	if ok, err := s.m.pg.StartFindingVerifyRun(t.Context(), run.ID); err != nil || !ok {
		t.Fatalf("start=%t %v", ok, err)
	}
	return conv.ID
}

func TestFindingVerifierSeedIdempotentAndPreservesPrompt(t *testing.T) {
	s, fid := newVerifyServer(t)
	_ = fid
	a, _ := s.m.pg.GetAgentByKey(db.FindingVerifyAgentKey)
	if a == nil || a.Builtin || !a.Enabled {
		t.Fatalf("missing editable verifier: %+v", a)
	}
	if a.Name != "Finding Verifier" {
		t.Fatalf("agent name=%q", a.Name)
	}
	var triggers int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM agent_triggers WHERE agent_key=$1`, db.FindingVerifyAgentKey).Scan(&triggers); err != nil || triggers != 0 {
		t.Fatal("unexpected automatic trigger", triggers, err)
	}
	for _, tool := range s.findingVerifyTools() {
		tb, err := s.m.pg.GetTool(tool.Name())
		if err != nil || tb == nil || !tb.Enabled {
			t.Fatalf("tool %s not seeded/bound: %v %+v", tool.Name(), err, tb)
		}
	}
	if _, err := s.m.pg.SavePrompt(a.ID, "customized verifier prompt", "test", "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.seedFindingVerifier(); err != nil {
		t.Fatal(err)
	}
	var prompt string
	if err := s.m.pg.QueryRow(`SELECT p.template_text FROM agent_prompts p JOIN agents a ON a.current_prompt_id=p.id WHERE a.key=$1`, a.Key).Scan(&prompt); err != nil || prompt != "customized verifier prompt" {
		t.Fatal("seed overwrote prompt", prompt, err)
	}
	_, _ = s.m.pg.SavePrompt(a.ID, agent.VerifierDefaultPrompt, "restore", "test")
}

func TestRecordFindingVerificationToolReceipt(t *testing.T) {
	s, fid := newVerifyServer(t)
	record := s.findingVerifyTools()[1]
	call := func(convID int64, body string) (string, bool) {
		res, err := record.Call(intercept.WithConvID(t.Context(), convID), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}

	// false_positive without counterevidence: error, status unchanged, run still usable.
	conv1 := startVerifyRun(t, s, fid)
	out, isErr := call(conv1, `{"verdict":"false_positive","summary":"guard present","evidence":"re-read the manifest"}`)
	if !isErr || !strings.Contains(out, "false_positive verdict requires counterevidence") {
		t.Fatalf("FP without counterevidence: err=%t out=%q", isErr, out)
	}
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus == db.VerificationFalsePositive {
		t.Fatal("FP without counterevidence changed status")
	}
	out, isErr = call(conv1, `{"verdict":"false_positive","summary":"guard present","evidence":"re-read the manifest","counterevidence":"ClusterRoleBinding restricts the SA; privileged pods are rejected by admission"}`)
	if isErr {
		t.Fatalf("FP with counterevidence refused: %q", out)
	}
	f, _ = s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationFalsePositive {
		t.Fatalf("status=%q want false_positive", f.VerificationStatus)
	}
	if !strings.Contains(f.Counterevidence, "admission") {
		t.Fatalf("counterevidence not persisted: %q", f.Counterevidence)
	}

	// verified verdict on an HTTP finding with no bound/quoted evidence:
	// receipt refuses, status stays unverified, tool result carries the note.
	fid2, err := s.m.pg.AddFinding(0, 0, "sqli", "receipt test", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_verify_runs WHERE finding_id=$1)`, fid2)
		_, _ = s.m.pg.DeleteFinding(fid2)
	})
	if err := s.m.pg.SetFindingVerification(fid2, db.VerificationUnverified, 3, ""); err != nil {
		t.Fatal(err)
	}
	conv2 := startVerifyRun(t, s, fid2)
	out, isErr = call(conv2, `{"verdict":"verified","summary":"reproduced","evidence":"trust me","quotes":["a quote that appears nowhere"]}`)
	if isErr {
		t.Fatalf("verified receipt path errored: %q", out)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("tool result not json: %v %q", err, out)
	}
	if res["saved"] != true || res["verification"] != "unverified" {
		t.Fatalf("receipt result=%v want saved+unverified", res)
	}
	f2, _ := s.m.pg.GetFinding(fid2)
	if f2.VerificationStatus != db.VerificationUnverified {
		t.Fatalf("status=%q want unverified (agent judgment alone never verifies)", f2.VerificationStatus)
	}
}

// stubRefutingPeer is a minimal A2A peer whose streaming reply is REFUTED.
func stubRefutingPeer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("GET /.well-known/agent-card.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"name":"Stub","description":"stub","supportedInterfaces":[{"url":%q,"protocolBinding":"JSONRPC","protocolVersion":"1.0"}],"version":"1.0.0","capabilities":{"streaming":true},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[{"id":"verify","name":"verify"}]}`, srv.URL+"/rpc")
	})
	mux.HandleFunc("POST /rpc", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "SendStreamingMessage", "message/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			fl := w.(http.Flusher)
			ev := func(result string) {
				fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":%s}\n\n", req.ID, result)
				fl.Flush()
			}
			ev(`{"task":{"id":"t1","contextId":"ctx1","status":{"state":"TASK_STATE_WORKING"}}}`)
			ev(`{"artifactUpdate":{"taskId":"t1","contextId":"ctx1","artifact":{"artifactId":"a1","parts":[{"text":"REFUTED: a restrictive guard is present"}]},"lastChunk":true}}`)
			ev(`{"task":{"id":"t1","contextId":"ctx1","status":{"state":"TASK_STATE_COMPLETED"},"artifacts":[{"artifactId":"a1","parts":[{"text":"REFUTED: a restrictive guard is present"}]}]}}`)
		default:
			write := func(result string) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, result)
			}
			write(`{"task":{"id":"t1","contextId":"ctx1","status":{"state":"TASK_STATE_COMPLETED"}}}`)
		}
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestA2ARefutedMarksFalsePositive(t *testing.T) {
	s, fid := newVerifyServer(t)
	peer := stubRefutingPeer(t)
	t.Setenv("THREATX_A2A_VERIFIER_URL", peer.URL)
	t.Setenv("THREATX_A2A_ALLOW_LOCAL", "1")

	s.a2aVerifyRecordedFinding(fid, "high")
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationFalsePositive {
		t.Fatalf("REFUTED: status=%q want false_positive", f.VerificationStatus)
	}

	// REFUTED on an already-verified finding leaves it verified.
	fid2, err := s.m.pg.AddFinding(0, 0, "sqli", "verified first", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.DeleteFinding(fid2) })
	if err := s.m.pg.SetFindingVerification(fid2, db.VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	s.a2aVerifyRecordedFinding(fid2, "high")
	f2, _ := s.m.pg.GetFinding(fid2)
	if f2.VerificationStatus != db.VerificationVerified {
		t.Fatalf("REFUTED on verified: status=%q want verified", f2.VerificationStatus)
	}
}
