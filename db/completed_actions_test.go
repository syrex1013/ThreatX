package db

import (
	"strings"
	"testing"
	"time"
)

func TestCompletedActionDedupKeyNormalization(t *testing.T) {
	a := CompletedActionDedupKey(NormalizeCompletedAssetKey([]int64{9, 3}, "x"), "auth_check")
	b := CompletedActionDedupKey(NormalizeCompletedAssetKey([]int64{3, 9, 3}, "other summary"), "auth_check")
	if a != b {
		t.Fatalf("sorted asset ids must produce the same dedup key: %s vs %s", a, b)
	}
	if !strings.HasPrefix(NormalizeCompletedAssetKey([]int64{3, 9}, ""), "asset:3,9") {
		t.Fatal("asset ids must normalize to sorted asset key")
	}
	c := CompletedActionDedupKey(NormalizeCompletedAssetKey(nil, "Test https://App.Example.com/login for auth bypass"), "auth_check")
	d := CompletedActionDedupKey(NormalizeCompletedAssetKey(nil, "auth bypass on app.example.com/login"), "auth_check")
	if c != d {
		t.Fatalf("summary-derived host/path keys must match when asset_ids omitted: %s vs %s", c, d)
	}
	if CompletedActionDedupKey("host:app.example.com/login", "auth_check") == CompletedActionDedupKey("host:app.example.com/login", "access_control") {
		t.Fatal("different action categories must key differently")
	}
}

func TestCompletedActionLedgerPersistAndReject(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("ledger", "test completed actions", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	key := NormalizeCompletedAssetKey([]int64{42}, "")
	payload := map[string]any{
		"summary":         "Check /api/admin access control for missing auth",
		"action_category": "access_control",
		"asset_key":       key,
		"asset_ids":       []int64{42},
	}
	id, err := s.AddIntent(payload, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(id, "done"); err != nil {
		t.Fatal(err)
	}
	row, err := d.GetActiveCompletedAction(task.ID, CompletedActionDedupKey(key, "access_control"))
	if err != nil || row == nil {
		t.Fatalf("completed action row missing: err=%v row=%v", err, row)
	}
	if row.IntentID != id || row.ActionCategory != "access_control" {
		t.Fatalf("row=%+v", row)
	}
	// Expiry honored.
	if _, err := d.Exec(`UPDATE task_completed_actions SET expires_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	expired, err := d.GetActiveCompletedAction(task.ID, CompletedActionDedupKey(key, "access_control"))
	if err != nil || expired != nil {
		t.Fatalf("expired row must not block: %v %v", expired, err)
	}
	// Task TTL setting.
	if err := d.SetSetting("completed_action_ttl_seconds", "120"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key='completed_action_ttl_seconds'`) })
	if got := d.EffectiveCompletedActionTTL(); got != 120*time.Second {
		t.Fatalf("ttl=%s", got)
	}
}
