package memory

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestAntiPoisoningCanPromoteToScope(t *testing.T) {
	raw := Entry{Content: "HTTP/1.1 200 OK\nServer: nginx\n\n<html>secret</html>", Provenance: ProvenanceVerifiedTool}
	if CanPromoteToScope(raw, ScopeCompany) {
		t.Fatal("raw unverified HTTP response text must be blocked from company scope")
	}
	raw.TrafficRef = "traffic-123"
	if !CanPromoteToScope(raw, ScopeCompany) {
		t.Fatal("verified traffic_ref should allow promotion")
	}
	unverified := Entry{Content: "model guess about admin route", Provenance: ProvenanceUnverifiedModel}
	if CanPromoteToScope(unverified, ScopeGlobal) {
		t.Fatal("unverified_model must be blocked from global scope")
	}
	unverified.Metadata = map[string]any{"operator_approved": true}
	if !CanPromoteToScope(unverified, ScopeGlobal) {
		t.Fatal("explicit operator approval should allow promotion")
	}
	if !CanPromoteToScope(unverified, ScopeTask) {
		t.Fatal("task scope is always allowed")
	}
}

func TestTypedMemoryConflictResolutionAndStats(t *testing.T) {
	d := openMemoryTestDB(t)
	ctx := context.Background()
	expID, err := d.CreateExploration("governance", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) }()
	mem := New(d).Scope(expID)

	// Scope anti-poisoning hard gate on direct remember.
	if _, _, err := mem.Remember(ctx, Entry{
		Kind: KindSemantic, Category: "note", Content: "guess", Scope: ScopeGlobal,
		Provenance: ProvenanceUnverifiedModel, EntityType: "endpoint", Host: "app.example.test", EntityKey: "app.example.test|/login",
	}); err == nil || !strings.Contains(err.Error(), "anti-poisoning") {
		t.Fatalf("expected anti-poisoning block, got %v", err)
	}

	base := Entry{
		Kind: KindSemantic, Category: "endpoint", Title: "login", Content: "login rate limit is 100/min",
		Scope: ScopeTask, EntityType: "endpoint", Host: "app.example.test", EntityKey: "app.example.test|/login",
		Provenance: ProvenanceTrafficBound, TrafficRef: "t-1",
	}
	id1, ins, err := mem.Remember(ctx, base)
	if err != nil || !ins {
		t.Fatalf("first remember: id=%d ins=%v err=%v", id1, ins, err)
	}
	// Lower provenance conflicting content => pending_review, existing stays active.
	low := base
	low.Content = "login rate limit is 10/min"
	low.Provenance = ProvenanceUnverifiedModel
	low.TrafficRef = ""
	id2, _, err := mem.Remember(ctx, low)
	if err != nil {
		t.Fatal(err)
	}
	var conflict2, status2 string
	if err := d.QueryRow(`SELECT conflict_status, status FROM memory_entries WHERE id=$1`, id2).Scan(&conflict2, &status2); err != nil {
		t.Fatal(err)
	}
	if conflict2 != ConflictPendingReview || status2 != "active" {
		t.Fatalf("lower provenance conflict status=%s status=%s", conflict2, status2)
	}
	var status1 string
	_ = d.QueryRow(`SELECT status FROM memory_entries WHERE id=$1`, id1).Scan(&status1)
	if status1 != "active" {
		t.Fatalf("existing row must stay active for pending review, got %s", status1)
	}
	// Resolve conflict via lifecycle API (accept).
	if err := ResolveConflict(ctx, d, id2, "accept"); err != nil {
		t.Fatal(err)
	}
	_ = d.QueryRow(`SELECT conflict_status FROM memory_entries WHERE id=$1`, id2).Scan(&conflict2)
	if conflict2 != ConflictResolved {
		t.Fatalf("resolved conflict_status=%s", conflict2)
	}
	// Higher provenance conflicting content auto-resolves and links supersedes_id.
	high := base
	high.Content = "login rate limit is 5/min via operator confirmation"
	high.Provenance = ProvenanceOperator
	id3, _, err := mem.Remember(ctx, high)
	if err != nil {
		t.Fatal(err)
	}
	var conflict3 string
	var supersedes3 *int64
	if err := d.QueryRow(`SELECT conflict_status, supersedes_id FROM memory_entries WHERE id=$1`, id3).Scan(&conflict3, &supersedes3); err != nil {
		t.Fatal(err)
	}
	if conflict3 != ConflictResolved || supersedes3 == nil || *supersedes3 == 0 {
		t.Fatalf("higher provenance conflict_status=%s supersedes=%v", conflict3, supersedes3)
	}
	// Equal provenance + newer timestamp auto-resolves.
	eq := base
	eq.Content = "login rate limit is 3/min newest"
	eq.Provenance = ProvenanceOperator
	id4, _, err := mem.Remember(ctx, eq)
	if err != nil {
		t.Fatal(err)
	}
	var conflict4 string
	_ = d.QueryRow(`SELECT conflict_status FROM memory_entries WHERE id=$1`, id4).Scan(&conflict4)
	if conflict4 != ConflictResolved {
		t.Fatalf("equal provenance newer conflict_status=%s", conflict4)
	}
	// Hit count increments asynchronously on Recall.
	hits, err := mem.Recall(ctx, RecallQuery{Text: "login rate limit", Limit: 5, MemoryOnly: true})
	if err != nil || len(hits) == 0 {
		t.Fatalf("recall: %v hits=%+v", err, hits)
	}
	deadline := time.Now().Add(2 * time.Second)
	hitIncremented := false
	for time.Now().Before(deadline) {
		var hitCount int
		_ = d.QueryRow(`SELECT hit_count FROM memory_entries WHERE id=$1`, id4).Scan(&hitCount)
		if hitCount > 0 {
			hitIncremented = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !hitIncremented {
		t.Fatal("hit_count was not incremented on Recall")
	}
}

func TestConsolidateEpisodicToSemantic(t *testing.T) {
	d := openMemoryTestDB(t)
	ctx := context.Background()
	expID, err := d.CreateExploration("consolidate", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) }()
	mem := New(d).Scope(expID)
	for i := 0; i < 2; i++ {
		if _, _, err := mem.Remember(ctx, Entry{
			Kind: KindEpisodic, Category: "note", Title: "scratch", Content: "login response always 302 then 200",
			Scope: ScopeTask, EntityType: "auth_quirk", Host: "app.example.test",
			Provenance: ProvenanceVerifiedTool, Confidence: 0.7,
		}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := ConsolidateTask(ctx, d, expID)
	if err != nil || n == 0 {
		t.Fatalf("consolidate n=%d err=%v", n, err)
	}
	var semantic int
	_ = d.QueryRow(`SELECT count(*) FROM memory_entries WHERE exploration_id=$1 AND kind='semantic' AND status='active' AND content ILIKE '%login response%'`, expID).Scan(&semantic)
	if semantic == 0 {
		t.Fatal("expected consolidated semantic entry")
	}
}
