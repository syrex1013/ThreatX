package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/memory"
)

func TestRenderRecallHitsIncludesCategory(t *testing.T) {
	body := renderRecallHits([]memory.Hit{{
		Source: "memory", Kind: "semantic", Category: "dead_end", ID: 12, Score: 0.81, Snippet: "already tried /admin",
	}}, 500)
	if !strings.Contains(body, "[memory/semantic/dead_end #12 score=0.810]") {
		t.Fatalf("category missing: %q", body)
	}
}

func attachApprovedCompany(t *testing.T, ts *db.ExplorationStore, approved bool) (taskID, companyID int64) {
	t.Helper()
	ctx := context.Background()
	if err := ts.DB().QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, ts.ID()).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	if err := ts.DB().QueryRowContext(ctx, `INSERT INTO companies(name, nkey) VALUES (md5(random()::text), md5(random()::text)) RETURNING id`).Scan(&companyID); err != nil {
		t.Skipf("companies insert unavailable: %v", err)
	}
	t.Cleanup(func() { _, _ = ts.DB().Exec(`DELETE FROM companies WHERE id=$1`, companyID) })
	if _, err := ts.DB().ExecContext(ctx, `INSERT INTO task_scope(task_id, kind, company_id, approved_by_operator) VALUES ($1,'company',$2,$3)`, taskID, companyID, approved); err != nil {
		t.Fatal(err)
	}
	return taskID, companyID
}

func companyActiveCount(t *testing.T, d *db.DB, companyID int64, needle string) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM memory_entries WHERE company_id=$1 AND status='active' AND content ILIKE '%' || $2 || '%'`, companyID, needle).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestMemoryRememberPromotesSemanticToCompany(t *testing.T) {
	store := guardTaskStore(t)
	_, companyID := attachApprovedCompany(t, store, true)
	ts := NewToolSet(store, "worker")
	ctx := context.Background()

	res, err := ts.memoryRememberTool().Call(ctx, json.RawMessage(`{"kind":"semantic","category":"dead_end","content":"login form is a dead end xyzzy-promote"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("semantic remember: err=%v res=%s", err, res.Flatten())
	}
	if companyActiveCount(t, store.DB(), companyID, "xyzzy-promote") != 1 {
		t.Fatal("semantic remember must promote to approved company scope")
	}

	res, err = ts.memoryRememberTool().Call(ctx, json.RawMessage(`{"kind":"semantic","category":"dead_end","content":"login form is a dead end xyzzy-promote"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("repeat remember: err=%v res=%s", err, res.Flatten())
	}
	if companyActiveCount(t, store.DB(), companyID, "xyzzy-promote") != 1 {
		t.Fatal("repeat promotion must deduplicate")
	}

	res, err = ts.memoryRememberTool().Call(ctx, json.RawMessage(`{"kind":"episodic","category":"note","content":"scratch note xyzzy-episodic"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("episodic remember: err=%v res=%s", err, res.Flatten())
	}
	if companyActiveCount(t, store.DB(), companyID, "xyzzy-episodic") != 0 {
		t.Fatal("episodic remember must stay task-only")
	}
}

func TestMemoryRememberUnapprovedCompanyNoPromote(t *testing.T) {
	store := guardTaskStore(t)
	_, companyID := attachApprovedCompany(t, store, false)
	ts := NewToolSet(store, "worker")
	res, err := ts.memoryRememberTool().Call(context.Background(), json.RawMessage(`{"kind":"semantic","content":"should stay local xyzzy-unapproved"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("remember: err=%v res=%s", err, res.Flatten())
	}
	if companyActiveCount(t, store.DB(), companyID, "xyzzy-unapproved") != 0 {
		t.Fatal("unapproved company scope must not receive writes")
	}
}

func TestMemoryRememberSupersedeReplacesCompanyEntry(t *testing.T) {
	store := guardTaskStore(t)
	_, companyID := attachApprovedCompany(t, store, true)
	ts := NewToolSet(store, "worker")
	ctx := context.Background()

	res, err := ts.memoryRememberTool().Call(ctx, json.RawMessage(`{"kind":"semantic","category":"note","content":"rate limit is 100 xyzzy-old"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("remember: err=%v res=%s", err, res.Flatten())
	}
	var payload struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &payload); err != nil || payload.ID <= 0 {
		t.Fatalf("remember id: %v body=%s", err, res.Flatten())
	}
	corr, _ := json.Marshal(map[string]any{
		"kind": "semantic", "category": "note", "content": "rate limit is 10 xyzzy-new", "supersedes_id": payload.ID,
	})
	res, err = ts.memoryRememberTool().Call(ctx, corr, nil)
	if err != nil || res.IsError {
		t.Fatalf("supersede: err=%v res=%s", err, res.Flatten())
	}
	if companyActiveCount(t, store.DB(), companyID, "xyzzy-old") != 0 {
		t.Fatal("supersede must retire the old company entry")
	}
	if companyActiveCount(t, store.DB(), companyID, "xyzzy-new") != 1 {
		t.Fatal("supersede must write the corrected company entry")
	}
}

func TestHarvestDeadEndPromotesToCompany(t *testing.T) {
	store := guardTaskStore(t)
	taskID, companyID := attachApprovedCompany(t, store, true)
	intentID, err := store.AddNode("intent", map[string]any{"summary": "probe dead.example xyzzy-harvest"}, 0, "done", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(db.Activity{
		NodeID: &intentID, Worker: "work#1", Kind: "tool_use", Tool: "http_request",
		Summary: "GET https://dead.example xyzzy-harvest",
	}); err != nil {
		t.Fatal(err)
	}
	HarvestIntentMemory(context.Background(), store, store.DB().Assets(), store.DB(), IntentHarvestInput{
		TaskID: taskID, ExplorationID: store.ID(), IntentID: intentID, WorkerName: "work#1",
		IntentSummary: "probe dead.example xyzzy-harvest", State: "done",
	})
	if companyActiveCount(t, store.DB(), companyID, "xyzzy-harvest") == 0 {
		t.Fatal("auto-harvested dead end must promote to company scope")
	}
}

func TestWorkerSystemIncludesMemoryDiscipline(t *testing.T) {
	staticPart, _ := workerSystemParts("", "", "/data", "/data/tasks/1/i1")
	if !strings.Contains(staticPart, "tagged dead_end") {
		t.Fatal("worker system prompt missing memory discipline")
	}
}
