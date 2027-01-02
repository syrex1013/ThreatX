package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestControlMCPDisabledAndBearerAuth(t *testing.T) {
	t.Setenv("THREATX_CONTROL_MCP_TOKEN", "")
	s := &Server{}
	call := func(method, auth, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/control/mcp", strings.NewReader(body))
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		s.controlMCP(w, r)
		return w
	}
	if w := call("POST", "", `{}`); w.Code != http.StatusNotFound {
		t.Fatalf("disabled status=%d", w.Code)
	}
	t.Setenv("THREATX_CONTROL_MCP_TOKEN", "control-secret")
	if w := call("POST", "Bearer wrong", `{}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token status=%d", w.Code)
	}
	w := call("POST", "Bearer control-secret", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "protocolVersion") {
		t.Fatalf("initialize status=%d body=%s", w.Code, w.Body.String())
	}
	w = call("POST", "Bearer control-secret", `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if w.Code != 200 {
		t.Fatalf("tools/list status=%d", w.Code)
	}
	body := w.Body.String()
	for _, tool := range []string{"list_tasks", "get_poc_bundle", "pause_task", "resume_task", "add_intent", "steer_work", "dismiss_finding", "retest_finding", "list_gap_chains"} {
		if !strings.Contains(body, `"`+tool+`"`) {
			t.Fatalf("control MCP tools/list missing %s", tool)
		}
	}
	if strings.Contains(body, "THREATX_PG_DSN") || strings.Contains(body, "SessionVault") && strings.Contains(body, "cookies") {
		t.Fatal("control MCP leaked secrets metadata")
	}
}

func TestFindingPocBundleJSONAndZIP(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	if err := s.m.pg.SetFindingVerifierTrace(f.FindingID, map[string]any{"verifier": "verify_sqli", "verdict": "verified", "reason": "test"}); err != nil {
		t.Fatal(err)
	}
	w := req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=json", f.FindingID), "")
	if w.Code != 200 {
		t.Fatalf("json bundle status=%d body=%s", w.Code, w.Body.String())
	}
	var bundle struct {
		FindingID     int64          `json:"finding_id"`
		CWE           string         `json:"cwe"`
		CVSSVector    string         `json:"cvss_vector"`
		CVSSScore     float64        `json:"cvss_score"`
		Replay        map[string]any `json:"replay"`
		VerifierTrace map[string]any `json:"verifier_trace"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.FindingID != f.FindingID || !strings.HasPrefix(bundle.CWE, "CWE-") || !strings.Contains(bundle.CVSSVector, "CVSS:3.1") || bundle.Replay == nil {
		t.Fatalf("incomplete bundle: %+v", bundle)
	}
	if bundle.VerifierTrace["verdict"] != "verified" {
		t.Fatalf("verifier trace missing: %+v", bundle.VerifierTrace)
	}
	w = req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=zip", f.FindingID), "")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "zip") {
		t.Fatalf("zip bundle status=%d ct=%s", w.Code, w.Header().Get("Content-Type"))
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, file := range zr.File {
		found[file.Name] = true
	}
	for _, want := range []string{"bundle.json", "replay.json", "verifier_trace.json"} {
		if !found[want] {
			t.Fatalf("zip missing %s: %v", want, found)
		}
	}
}

func TestRepeaterScopeEnforcementAndHandToWorker(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	var taskID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	// Out-of-scope target must be refused before any outbound request.
	w := req("POST", fmt.Sprintf("/api/tasks/%d/repeater/send", taskID), `{"method":"GET","url":"http://outside.invalid/x","headers":[]}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope status=%d body=%s", w.Code, w.Body.String())
	}
	seedServerEvidenceFlow(t, s, "rp-seed-1", []byte("ok"))
	w = req("POST", fmt.Sprintf("/api/tasks/%d/repeater/hand-to-worker", taskID), `{"traffic_id":"rp-seed-1","note":"verify response diff"}`)
	if w.Code != 200 {
		t.Fatalf("hand-to-worker status=%d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		IntentID int64 `json:"intent_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.IntentID <= 0 {
		t.Fatalf("intent not created: %v %s", err, w.Body.String())
	}
	task, ok := s.m.Task(fmt.Sprint(taskID))
	if !ok {
		t.Fatal("task missing")
	}
	node, err := task.Store.GetNode(out.IntentID)
	if err != nil || node == nil || !strings.Contains(string(node.Payload), "rp-seed-1") {
		t.Fatalf("intent missing traffic ref: %v %+v", err, node)
	}
	// Progression endpoint exposes deterministic stage.
	w = req("GET", fmt.Sprintf("/api/tasks/%d/progression", taskID), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"stage"`) {
		t.Fatalf("progression status=%d body=%s", w.Code, w.Body.String())
	}
}
