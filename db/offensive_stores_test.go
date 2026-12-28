package db

import (
	"strings"
	"testing"
	"time"
)

func offensiveTestDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	task, err := d.CreateTask("offensive store test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		d.Close()
	})
	return d, task.ID
}

func TestAttackStateMergeAndPersistence(t *testing.T) {
	d, taskID := offensiveTestDB(t)
	as := d.Assets()
	patch := AttackStatePatch{Accesses: []any{map[string]any{"method": "ssh", "host": "a"}}, Kind: "probe", Event: map[string]any{"note": "first"}}
	if err := as.UpsertAttackState(taskID, "host-a", patch); err != nil {
		t.Fatal(err)
	}
	// Same entry again is deduplicated; a new one is added; another host is
	// independent and nothing is ever evicted.
	if err := as.UpsertAttackState(taskID, "host-a", AttackStatePatch{Accesses: []any{
		map[string]any{"method": "ssh", "host": "a"},
		map[string]any{"method": "smb", "host": "b"},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := as.UpsertAttackState(taskID, "host-b", AttackStatePatch{Pivots: []any{"host-a -> host-b"}}); err != nil {
		t.Fatal(err)
	}
	st, err := as.GetAttackState(taskID, "host-a")
	if err != nil || st == nil {
		t.Fatalf("get host-a: %+v err=%v", st, err)
	}
	if len(st.Accesses) != 2 {
		t.Fatalf("accumulated accesses = %d, want 2 (deduped + retained)", len(st.Accesses))
	}
	all, err := as.ListAttackStates(taskID)
	if err != nil || len(all) != 2 {
		t.Fatalf("list = %d err=%v, want 2 hosts", len(all), err)
	}
}

func TestOOBPersistedCallbackIsolation(t *testing.T) {
	d, taskID := offensiveTestDB(t)
	as := d.Assets()
	if _, err := as.CreateOOBCallback(taskID, "tok-1", "http", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	ok, err := as.RecordOOBHit(taskID, "tok-1", "rh", "sh")
	if err != nil || !ok {
		t.Fatalf("hit: ok=%v err=%v", ok, err)
	}
	// Another task cannot record a hit on this token.
	other, err := d.CreateTask("oob other task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(other.ID) })
	if ok, _ := as.RecordOOBHit(other.ID, "tok-1", "rh", "sh"); ok {
		t.Fatal("token leaked across tasks")
	}
	rec, err := as.GetOOBCallback(taskID, "tok-1")
	if err != nil || rec == nil || rec.HitCount != 1 {
		t.Fatalf("record=%+v err=%v", rec, err)
	}
	list, err := as.ListOOBCallbacks(taskID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list=%d err=%v", len(list), err)
	}
	if n, err := as.ExpireOOBCallbacks(time.Now().Add(2 * time.Hour)); err != nil || n < 1 {
		t.Fatalf("expire n=%d err=%v", n, err)
	}
}

func TestTargetCooldownPersistence(t *testing.T) {
	d, taskID := offensiveTestDB(t)
	as := d.Assets()
	until := time.Now().Add(time.Minute)
	if err := as.SetTargetCooldown(taskID, "target.test", "waf_ban", until, "429 spam", 3); err != nil {
		t.Fatal(err)
	}
	active, err := as.ActiveTargetCooldown(taskID, "target.test", time.Now())
	if err != nil || active == nil || active.Failures != 3 || active.Kind != "waf_ban" {
		t.Fatalf("active=%+v err=%v", active, err)
	}
	if expired, _ := as.ActiveTargetCooldown(taskID, "target.test", until.Add(time.Second)); expired != nil {
		t.Fatalf("cooldown did not expire: %+v", expired)
	}
	if err := as.ClearTargetCooldown(taskID, "target.test", "waf_ban"); err != nil {
		t.Fatal(err)
	}
	if active, _ := as.ActiveTargetCooldown(taskID, "target.test", time.Now()); active != nil {
		t.Fatalf("cleared cooldown still active: %+v", active)
	}
}

func TestCoverageDomainsPersistenceAndMissing(t *testing.T) {
	d, taskID := offensiveTestDB(t)
	as := d.Assets()
	if err := as.UpsertCoverageDomain(taskID, 42, "sqli", []string{"quote payload reflected"}, []string{"fact-1"}); err != nil {
		t.Fatal(err)
	}
	rows, err := as.ListCoverageDomains(taskID)
	if err != nil || len(rows) != 1 || rows[0].Domain != "sqli" || rows[0].AssetID != 42 {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	if len(rows[0].Facts) != 1 || rows[0].Facts[0] != "quote payload reflected" {
		t.Fatalf("facts=%+v", rows[0].Facts)
	}
	missing, err := as.MissingCoverageDomains(taskID, 42, []string{"sqli", "xss", "ssrf"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(missing, ",") != "xss,ssrf" {
		t.Fatalf("missing=%v", missing)
	}
}
