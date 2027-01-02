package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRetentionRollupAndPrune(t *testing.T) {
	d := notifyTestDB(t)
	defer d.Close()
	old := time.Now().UTC().AddDate(0, 0, -200)
	if _, err := d.Exec(`INSERT INTO llm_usage(ts, profile_name, model, input_tokens, output_tokens, cache_read, cache_write) VALUES
		($1,'p1','m1',100,50,10,5),($1,'p1','m1',200,100,20,0)`, old); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO audit_events(ts, actor, role, action, target) VALUES($1,'a','admin','old.action','x')`, old); err != nil {
		t.Fatal(err)
	}
	cfg := RetentionConfig{Enabled: true, LLMUsageDays: 180, AuditDays: 30}
	res, err := d.RunRetention(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Deleted["llm_usage"] < 2 || res.Deleted["audit_events"] < 1 {
		t.Fatalf("unexpected deleted counts: %+v", res)
	}
	var calls, in, out, cr, cw int64
	day := old.Format("2006-01-02")
	if err := d.QueryRow(`SELECT calls, input_tokens, output_tokens, cache_read, cache_write FROM usage_rollups
		WHERE day=$1 AND profile_name='p1' AND model='m1'`, day).Scan(&calls, &in, &out, &cr, &cw); err != nil {
		t.Fatal(err)
	}
	if calls < 2 || in < 300 || out < 150 || cr < 30 || cw < 5 {
		t.Fatalf("rollup totals = %d/%d/%d/%d/%d", calls, in, out, cr, cw)
	}
	var remaining int
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE ts=$1 AND profile_name='p1'`, old).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("old usage rows remain: %d (%v)", remaining, err)
	}
	if _, err := d.Exec(`DELETE FROM usage_rollups WHERE day=$1 AND profile_name='p1'`, day); err != nil {
		t.Fatal(err)
	}
}

func TestChainRunLifecycle(t *testing.T) {
	d := notifyTestDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("chain run task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	steps := []ChainStepState{
		{Action: "confirm sqli"}, {Action: "extract creds"}, {Action: "reuse creds"},
	}
	run, err := d.CreateChainRun(task.ID, "chain-1", "SQLi chain", "summary", "high", steps)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "planned" || len(run.Steps) != 3 {
		t.Fatalf("created run: %+v", run)
	}
	if _, err := d.ChainStepAdvance(run.ID, 0, "verified", "", "", nil); err == nil {
		t.Fatal("advance before start must fail")
	}
	if _, err := d.ChainRunTransition(run.ID, "start"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ChainStepAdvance(run.ID, 1, "verified", "", "", nil); err == nil {
		t.Fatal("out-of-order advance must fail")
	}
	if _, err := d.ChainStepAdvance(run.ID, 0, "verified", "proof", "Credential.Read", []byte(`{"quote":"q"}`)); err != nil {
		t.Fatal(err)
	}
	run, err = d.ChainStepAdvance(run.ID, 1, "verified", "creds", "Session.Forge", nil)
	if err != nil {
		t.Fatal(err)
	}
	run, err = d.ChainStepAdvance(run.ID, 2, "unverified", "not yet", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "running" || run.CurrentStep != 2 {
		t.Fatalf("unverified last step should keep chain running for retry: %+v", run)
	}
	run, err = d.ChainStepAdvance(run.ID, 2, "verified", "admin", "Administer.Account", nil)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "verified" || run.FinishedAt == nil {
		t.Fatalf("completed run: %+v", run)
	}
	run, err = d.ChainRunTransition(run.ID, "replay")
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "running" || run.CurrentStep != 0 || run.Steps[0].Status != "pending" || run.FinishedAt != nil {
		t.Fatalf("replayed run: %+v", run)
	}
	if _, err := d.ChainRunTransition(run.ID, "pause"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ChainRunTransition(run.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	run, err = d.ChainRunTransition(run.ID, "cancel")
	if err != nil || run.Status != "cancelled" {
		t.Fatalf("cancel: %+v %v", run, err)
	}
}

func TestUserEngagementScopeAndEvalMetrics(t *testing.T) {
	d := notifyTestDB(t)
	defer d.Close()
	_, _ = d.Exec(`DELETE FROM users WHERE username='oidcuser' OR oidc_subject='sub-123'`)
	u, err := d.CreateOIDCUser("oidcuser", "o@example.test", "sub-123", RoleReadonly)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteUser(u.ID) })
	e, err := d.Engagements().CreateEngagement(EngagementInput{Name: "scope-test-eng"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM engagements WHERE id=$1`, e.ID) })
	if err := d.SetUserEngagementScope(u.ID, true, []int64{e.ID}); err != nil {
		t.Fatal(err)
	}
	restricted, ids, err := d.UserEngagementScope(u.ID)
	if err != nil || !restricted || len(ids) != 1 || ids[0] != e.ID {
		t.Fatalf("scope: %v %v %v", restricted, ids, err)
	}
	found, err := d.UserByOIDCSubject("sub-123")
	if err != nil || found == nil || found.ID != u.ID {
		t.Fatalf("UserByOIDCSubject: %+v %v", found, err)
	}
	// Evaluation metrics: classical TP/FP/FN/TN.
	m := ComputeEvalMetrics([]EvalSample{
		{Case: "a", Expected: true, Detected: true, Verified: true, Tokens: 100},
		{Case: "b", Expected: true, Detected: false, Tokens: 50},
		{Case: "c", Expected: false, Detected: false},
		{Case: "d", Expected: false, Detected: true},
	})
	if m.TP != 1 || m.FN != 1 || m.TN != 1 || m.FP != 1 {
		t.Fatalf("confusion: %+v", m)
	}
	if m.Precision != 0.5 || m.Recall != 0.5 || m.F1 != 0.5 || m.TotalTokens != 150 {
		t.Fatalf("metrics: %+v", m)
	}
}

func TestTaskRequiresEngagement(t *testing.T) {
	d := notifyTestDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("no engagement task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if task.EngagementID == nil {
		t.Fatal("task created without engagement must be assigned the Default engagement")
	}
	def, err := d.Engagements().GetEngagement(*task.EngagementID)
	if err != nil || def == nil || def.Name != DefaultEngagementName {
		t.Fatalf("default engagement: %+v err=%v", def, err)
	}
	// The column is NOT NULL after migration 0052.
	var nullable string
	if err := d.QueryRow(`SELECT is_nullable FROM information_schema.columns WHERE table_name='tasks' AND column_name='engagement_id'`).Scan(&nullable); err != nil {
		t.Fatal(err)
	}
	if nullable != "NO" {
		t.Fatalf("tasks.engagement_id nullable=%q, want NO", nullable)
	}
	// Deleting the engagement that owns a task must fail.
	if err := d.Engagements().DeleteEngagement(*task.EngagementID); !errors.Is(err, ErrEngagementHasTasks) {
		t.Fatalf("delete engagement with task: %v", err)
	}
}

func TestCoverageAdvice(t *testing.T) {
	d := notifyTestDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("advisor task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Exec(`INSERT INTO coverage_ledger(task_id, surface, risk_area, outcome, evidence, reason, worker)
		VALUES($1,'https://app.test/login','authentication','no_issue_found','login tested','ok','w1')`, task.ID); err != nil {
		t.Fatal(err)
	}
	advice, err := d.Assets().CoverageAdvice(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(advice.Covered) != 1 || len(advice.Suggestions) == 0 || len(advice.HighEVNext) == 0 {
		t.Fatalf("advice: %+v", advice)
	}
}
