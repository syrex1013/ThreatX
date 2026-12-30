package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

func TestReportHTTPCreateGetPatchMarkdownDelete(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	s := &Server{m: m}
	stamp := time.Now().UnixNano()

	task, err := m.CreateTaskWithOptions(fmt.Sprintf("report task %d", stamp), "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskNum := mustTaskID(t, task.ID)

	verifiedID, err := m.pg.AddFinding(taskNum, 0, "SQLi", "SQL Injection", "high", "sum", "ev", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteFinding(verifiedID)
	if err := m.pg.SetFindingVerification(verifiedID, db.VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	unverifiedID, err := m.pg.AddFinding(taskNum, 0, "XSS", "Reflected XSS", "low", "sum", "ev", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteFinding(unverifiedID)
	cvss := 7.5
	if _, err := m.pg.SetFindingTemplateFields(verifiedID, &cvss, "V5", "cond", "res", "CWE-89", "patch it"); err != nil {
		t.Fatal(err)
	}

	// candidates excludes unverified
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/reports/candidates?task_id=%d", taskNum), nil)
	rec := httptest.NewRecorder()
	s.reportCandidates(rec, req)
	if rec.Code != 200 {
		t.Fatalf("candidates status=%d body=%s", rec.Code, rec.Body.String())
	}
	var cand struct {
		Findings []FindingDTO `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cand); err != nil {
		t.Fatal(err)
	}
	if len(cand.Findings) != 1 || cand.Findings[0].ID != i64s(verifiedID) {
		t.Fatalf("candidates=%+v", cand.Findings)
	}

	// bad pairing -> 400
	badReq := httptest.NewRequest(http.MethodPost, "/api/reports", bytes.NewReader([]byte(`{"title":"x","scope_kind":"task"}`)))
	badRec := httptest.NewRecorder()
	s.createReport(badRec, badReq)
	if badRec.Code != 400 {
		t.Fatalf("bad pairing status=%d body=%s", badRec.Code, badRec.Body.String())
	}

	// missing report -> 404
	missReq := httptest.NewRequest(http.MethodGet, "/api/reports/999999999", nil)
	missReq.SetPathValue("id", "999999999")
	missRec := httptest.NewRecorder()
	s.getReportDetail(missRec, missReq)
	if missRec.Code != 404 {
		t.Fatalf("missing status=%d", missRec.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"title": "HTTP Report", "scope_kind": "task", "task_id": taskNum,
		"finding_ids": []int64{verifiedID},
	})
	req = httptest.NewRequest(http.MethodPost, "/api/reports", bytes.NewReader(body))
	rec = httptest.NewRecorder()
	s.createReport(rec, req)
	if rec.Code != 201 {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created ReportDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID <= 0 || created.FindingCount != 1 {
		t.Fatalf("created=%+v", created)
	}
	defer func() { _ = m.pg.Reports().DeleteReport(created.ID) }()

	getReq := httptest.NewRequest(http.MethodGet, "/api/reports/"+i64s(created.ID), nil)
	getReq.SetPathValue("id", i64s(created.ID))
	getRec := httptest.NewRecorder()
	s.getReportDetail(getRec, getReq)
	if getRec.Code != 200 {
		t.Fatalf("get status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var got struct {
		Report   ReportDTO    `json:"report"`
		Findings []FindingDTO `json:"findings"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || got.Findings[0].CvssScore == nil || *got.Findings[0].CvssScore != 7.5 {
		t.Fatalf("get findings=%+v", got.Findings)
	}

	// patch PII
	patchBody, _ := json.Marshal(map[string]any{"tester_email": "ada@example.com", "tester_name": "Ada"})
	patchReq := httptest.NewRequest(http.MethodPatch, "/api/reports/"+i64s(created.ID), bytes.NewReader(patchBody))
	patchReq.SetPathValue("id", i64s(created.ID))
	patchRec := httptest.NewRecorder()
	s.updateReport(patchRec, patchReq)
	if patchRec.Code != 200 {
		t.Fatalf("patch status=%d body=%s", patchRec.Code, patchRec.Body.String())
	}

	// markdown
	mdReq := httptest.NewRequest(http.MethodGet, "/api/reports/"+i64s(created.ID)+"/markdown", nil)
	mdReq.SetPathValue("id", i64s(created.ID))
	mdRec := httptest.NewRecorder()
	s.reportMarkdown(mdRec, mdReq)
	if mdRec.Code != 200 {
		t.Fatalf("markdown status=%d body=%s", mdRec.Code, mdRec.Body.String())
	}
	md := mdRec.Body.String()
	for _, want := range []string{"## 3. Vulnerabilities", "### 3.1.", "**7.5**", "## 5. Remediation Priority", "ada@example.com"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q\n%s", want, md)
		}
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/api/reports/"+i64s(created.ID), nil)
	delReq.SetPathValue("id", i64s(created.ID))
	delRec := httptest.NewRecorder()
	s.deleteReport(delRec, delReq)
	if delRec.Code != 200 {
		t.Fatalf("delete status=%d body=%s", delRec.Code, delRec.Body.String())
	}
}
