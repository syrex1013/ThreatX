package db

import (
	"errors"
	"strings"
	"testing"
)

func verifyRunDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	fid, err := d.AddFinding(0, 0, "verify-test", "test vulnerability", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFinding(fid)
	})
	return d, fid
}

func TestFindingVerifyRunsDedupeRecordFinish(t *testing.T) {
	d, fid := verifyRunDB(t)
	ctx := t.Context()
	r, c, created, err := d.CreateFindingVerifyRun(ctx, fid, "note")
	if err != nil || !created || c == nil {
		t.Fatalf("create=%+v conv=%v created=%t err=%v", r, c, created, err)
	}
	if c.AgentKey != FindingVerifyAgentKey {
		t.Fatalf("agent_key=%q want %q", c.AgentKey, FindingVerifyAgentKey)
	}
	r2, c2, created2, err := d.CreateFindingVerifyRun(ctx, fid, "again")
	if err != nil || created2 || c2 != nil || r2.ID != r.ID {
		t.Fatalf("dedupe=%+v conv=%v created=%t err=%v", r2, c2, created2, err)
	}
	if !d.HasActiveFindingVerifyRun(fid) {
		t.Fatal("HasActive false while pending")
	}
	var msgCount int
	var firstSummary string
	if err := d.QueryRow(`SELECT count(*), COALESCE(max(summary),'') FROM conversation_activities WHERE conversation_id=$1 AND kind='user'`, c.ID).Scan(&msgCount, &firstSummary); err != nil {
		t.Fatal(err)
	}
	if msgCount != 1 || !strings.HasPrefix(firstSummary, "Please verify vulnerability #") {
		t.Fatalf("first messages=%d summary=%q", msgCount, firstSummary)
	}
	for _, tc := range []struct{ verdict, summary, evidence string }{
		{"bogus", "s", "e"},
		{"verified", " ", "e"},
		{"verified", "s", strings.Repeat("x", 128001)},
	} {
		if err := d.RecordFindingVerifyResult(ctx, c.ID, tc.verdict, tc.summary, tc.evidence); err == nil {
			t.Fatalf("bad verdict accepted: %+v", tc)
		}
	}
	// Pending cannot record.
	if err := d.RecordFindingVerifyResult(ctx, c.ID, "verified", "s", "e"); !errors.Is(err, ErrVerifyNotRunning) {
		t.Fatalf("pending record err=%v", err)
	}
	if ok, err := d.StartFindingVerifyRun(ctx, r.ID); err != nil || !ok {
		t.Fatalf("start=%t %v", ok, err)
	}
	if err := d.RecordFindingVerifyResult(ctx, c.ID, "inconclusive", "s", "e"); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingVerifyResult(ctx, c.ID, "inconclusive", "s", "e"); err != nil {
		t.Fatalf("identical retry refused: %v", err)
	}
	if err := d.RecordFindingVerifyResult(ctx, c.ID, "verified", "other", "e"); !errors.Is(err, ErrVerifyNotRunning) {
		t.Fatalf("second verdict err=%v", err)
	}
	full, err := d.FindingVerifyRunForConversation(ctx, c.ID)
	if err != nil || full == nil || full.Verdict != "inconclusive" || full.ID != r.ID {
		t.Fatalf("for-conv=%+v err=%v", full, err)
	}
	if err := d.FinishFindingVerifyRun(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if d.HasActiveFindingVerifyRun(fid) {
		t.Fatal("HasActive true after finish")
	}
	if err := d.RecordFindingVerifyResult(ctx, c.ID, "inconclusive", "s", "e"); !errors.Is(err, ErrVerifyNotRunning) {
		t.Fatalf("record after finish err=%v", err)
	}
	rows, err := d.ListFindingVerifyRuns(fid)
	if err != nil || len(rows) != 1 || rows[0].Status != "completed" || rows[0].FinishedAt == nil {
		t.Fatalf("list=%+v err=%v", rows, err)
	}
	// Finish must not touch finding verification_status/triage.
	f, err := d.GetFinding(fid)
	if err != nil || f.VerificationStatus == VerificationVerified || f.VerificationStatus == VerificationFalsePositive {
		t.Fatalf("finish changed finding verification: %+v err=%v", f, err)
	}
	// New run allowed after finish.
	r3, _, created3, err := d.CreateFindingVerifyRun(ctx, fid, "")
	if err != nil || !created3 || r3.ID == r.ID {
		t.Fatalf("recreate=%+v created=%t err=%v", r3, created3, err)
	}
	if err := d.FinishFindingVerifyRun(r3.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	rows, _ = d.ListFindingVerifyRuns(fid)
	if len(rows) != 2 || rows[0].ID != r3.ID || rows[0].Status != "failed" {
		t.Fatalf("missing verdict should fail on completed: %+v", rows)
	}
}

func TestFindingVerifyRunsCascadeDelete(t *testing.T) {
	d, fid := verifyRunDB(t)
	if _, _, _, err := d.CreateFindingVerifyRun(t.Context(), fid, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteFinding(fid); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM finding_verify_runs WHERE finding_id=$1`, fid).Scan(&n); err != nil || n != 0 {
		t.Fatalf("cascade n=%d err=%v", n, err)
	}
}
