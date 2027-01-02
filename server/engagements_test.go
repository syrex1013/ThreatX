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

func TestEngagementHTTPCreateGetAssignDelete(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	s := &Server{m: m}
	stamp := time.Now().UnixNano()

	companyID, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("HTTP Eng Co %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.Companies().DeleteCompany(companyID) }()

	createBody, err := json.Marshal(map[string]any{
		"name":        fmt.Sprintf("HTTP Eng %d", stamp),
		"description": "d",
		"status":      "active",
		"company_ids": []int64{companyID},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/engagements", bytes.NewReader(createBody))
	rec := httptest.NewRecorder()
	s.createEngagement(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created db.Engagement
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID <= 0 || len(created.CompanyIDs) != 1 || created.CompanyIDs[0] != companyID {
		t.Fatalf("create response: %+v", created)
	}
	defer func() { _ = m.pg.Engagements().DeleteEngagement(created.ID) }()

	getReq := httptest.NewRequest(http.MethodGet, "/api/engagements/"+i64s(created.ID), nil)
	getReq.SetPathValue("id", i64s(created.ID))
	getRec := httptest.NewRecorder()
	s.getEngagement(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", getRec.Code, getRec.Body.String())
	}

	missReq := httptest.NewRequest(http.MethodGet, "/api/engagements/999999999", nil)
	missReq.SetPathValue("id", "999999999")
	missRec := httptest.NewRecorder()
	s.getEngagement(missRec, missReq)
	if missRec.Code != http.StatusNotFound {
		t.Fatalf("missing get status=%d body=%s", missRec.Code, missRec.Body.String())
	}

	badBody := []byte(`{"name":""}`)
	badReq := httptest.NewRequest(http.MethodPost, "/api/engagements", bytes.NewReader(badBody))
	badRec := httptest.NewRecorder()
	s.createEngagement(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("empty name status=%d body=%s", badRec.Code, badRec.Body.String())
	}

	task, err := m.CreateTaskWithOptions(fmt.Sprintf("eng http task %d", stamp), "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskNum := mustTaskID(t, task.ID)

	assignBody, err := json.Marshal(map[string]any{"task_ids": []int64{taskNum}})
	if err != nil {
		t.Fatal(err)
	}
	assignReq := httptest.NewRequest(http.MethodPost, "/api/engagements/"+i64s(created.ID)+"/tasks", bytes.NewReader(assignBody))
	assignReq.SetPathValue("id", i64s(created.ID))
	assignRec := httptest.NewRecorder()
	s.assignEngagementTasks(assignRec, assignReq)
	if assignRec.Code != http.StatusOK {
		t.Fatalf("assign status=%d body=%s", assignRec.Code, assignRec.Body.String())
	}
	dto := taskDTO(task, "created")
	if dto.EngagementID == nil || *dto.EngagementID != created.ID {
		t.Fatalf("live dto engagement=%v want %d", dto.EngagementID, created.ID)
	}

	// An engagement that still owns tasks cannot be deleted.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/engagements/"+i64s(created.ID), nil)
	delReq.SetPathValue("id", i64s(created.ID))
	delRec := httptest.NewRecorder()
	s.deleteEngagement(delRec, delReq)
	if delRec.Code != http.StatusConflict {
		t.Fatalf("delete with task status=%d body=%s, want 409", delRec.Code, delRec.Body.String())
	}
	// Moving the task to the Default engagement allows the delete.
	if _, err := m.pg.Engagements().AssignTasks(0, []int64{taskNum}); err != nil {
		t.Fatal(err)
	}
	delReq = httptest.NewRequest(http.MethodDelete, "/api/engagements/"+i64s(created.ID), nil)
	delReq.SetPathValue("id", i64s(created.ID))
	delRec = httptest.NewRecorder()
	s.deleteEngagement(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	var delResp map[string]any
	if err := json.Unmarshal(delRec.Body.Bytes(), &delResp); err != nil {
		t.Fatal(err)
	}
	if delResp["deleted"] != float64(1) {
		t.Fatalf("delete resp=%v", delResp)
	}
	persisted, err := m.pg.GetTask(taskNum)
	if err != nil || persisted == nil {
		t.Fatalf("get task: %v", err)
	}
	if persisted.EngagementID == nil || *persisted.EngagementID == created.ID {
		t.Fatalf("persisted engagement=%v want non-nil Default engagement", persisted.EngagementID)
	}
}

func TestEngagementHTTPBugBountyValidationAndCredentialFanout(t *testing.T) {
	t.Setenv("THREATX_DISABLE_PROGRAM_FETCH", "1")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	s := &Server{m: m}
	stamp := time.Now().UnixNano()

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/engagements", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.createEngagement(rec, req)
		return rec
	}
	if rec := post(`{"name":"bad host","bug_bounty":true,"program_url":"https://example.com/x"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad host status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := post(`{"name":"no url","bug_bounty":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("no url status=%d body=%s", rec.Code, rec.Body.String())
	}

	createBody, _ := json.Marshal(map[string]any{
		"name": fmt.Sprintf("BB HTTP %d", stamp), "status": "active",
		"bug_bounty": true, "program_url": "https://hackerone.com/acme",
		"hackerone_username": "acme_researcher", "bugcrowd_username": "acme_bc",
	})
	rec := post(string(createBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), bugBountyPassword()) {
		t.Fatal("password leaked in create response")
	}
	var created db.Engagement
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.Engagements().DeleteEngagement(created.ID) }()
	if created.ProgramPlatform != "hackerone" || created.ProgramFetchError == "" {
		t.Fatalf("fetch-disabled record missing: %+v", created)
	}

	task, err := m.CreateTaskWithOptions(fmt.Sprintf("bb http task %d", stamp), "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskNum := mustTaskID(t, task.ID)

	assignBody, _ := json.Marshal(map[string]any{"task_ids": []int64{taskNum}})
	assignReq := httptest.NewRequest(http.MethodPost, "/api/engagements/"+i64s(created.ID)+"/tasks", bytes.NewReader(assignBody))
	assignReq.SetPathValue("id", i64s(created.ID))
	assignRec := httptest.NewRecorder()
	s.assignEngagementTasks(assignRec, assignReq)
	if assignRec.Code != http.StatusOK {
		t.Fatalf("assign status=%d body=%s", assignRec.Code, assignRec.Body.String())
	}

	creds, err := m.pg.TaskCredentials(taskNum)
	if err != nil {
		t.Fatal(err)
	}
	byDomain := map[string]db.TaskCredential{}
	for _, c := range creds {
		byDomain[c.Domain] = c
	}
	ho, okKA := byDomain["wearehackerone.com"]
	bc, okKB := byDomain["bugcrowdninja.com"]
	if !okKA || !okKB {
		t.Fatalf("seeded domains missing: %+v", creds)
	}
	if ho.Username != "acme_researcher@wearehackerone.com" || bc.Username != "acme_bc@bugcrowdninja.com" {
		t.Fatalf("derived usernames: %q %q", ho.Username, bc.Username)
	}
	if ho.Password != bugBountyPassword() || bc.Password != bugBountyPassword() {
		t.Fatal("seeded password mismatch")
	}

	getReq := httptest.NewRequest(http.MethodGet, "/api/engagements/"+i64s(created.ID), nil)
	getReq.SetPathValue("id", i64s(created.ID))
	getRec := httptest.NewRecorder()
	s.getEngagement(getRec, getReq)
	if strings.Contains(getRec.Body.String(), bugBountyPassword()) {
		t.Fatal("password leaked in get response")
	}
}
