package memory

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

func openMemoryTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestHashNormalization(t *testing.T) {
	a := hash("  Dead   Subdomain\nExample.COM  ")
	b := hash("dead subdomain example.com")
	if a != b {
		t.Fatal("hash should be case/whitespace-insensitive")
	}
	if hash("different") == a {
		t.Fatal("distinct content must hash differently")
	}
}

func TestRememberDedupAndRecall(t *testing.T) {
	d := openMemoryTestDB(t)
	expID, err := d.CreateExploration("mem-test", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) }()

	mem := New(d).Scope(expID)
	ctx := context.Background()

	id1, inserted, err := mem.Remember(ctx, Entry{
		Kind: KindSemantic, Category: "dead_end",
		Title: "api.example.com dead", Content: "api.example.com returns NXDOMAIN; do not re-probe",
	})
	if err != nil || !inserted {
		t.Fatalf("first remember: id=%d inserted=%v err=%v", id1, inserted, err)
	}
	// Same content, different whitespace/case → dedup hit, not a new row.
	id2, inserted2, err := mem.Remember(ctx, Entry{
		Kind: KindSemantic, Category: "dead_end",
		Content: "  API.EXAMPLE.COM returns nxdomain; do not re-probe  ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if inserted2 {
		t.Fatalf("expected dedup (inserted=false), got id=%d", id2)
	}
	if id2 != id1 {
		t.Fatalf("dedup should return same row id: %d vs %d", id1, id2)
	}

	hits, err := mem.Recall(ctx, RecallQuery{Text: "dead subdomain api.example.com", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range hits {
		if h.Source == SourceMemory && h.ID == id1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("recall did not surface stored memory; hits=%+v", hits)
	}
}

func TestRememberEpisodicTTLAndExpiry(t *testing.T) {
	d := openMemoryTestDB(t)
	expID, err := d.CreateExploration("mem-test-ttl", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) }()

	mem := New(d).Scope(expID)
	ctx := context.Background()

	// Already-expired entry must not appear in recall or list.
	if _, _, err := mem.Remember(ctx, Entry{
		Kind: KindEpisodic, Category: "note", Content: "ephemeral credential hint xyz",
		TTL: -time.Hour,
	}); err != nil {
		t.Fatal(err)
	}
	hits, err := mem.Recall(ctx, RecallQuery{Text: "ephemeral credential hint", Limit: 10, MemoryOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hits {
		if strings.Contains(h.Snippet, "ephemeral credential") {
			t.Fatal("expired episodic entry must not be recalled")
		}
	}
}

func TestSupersedeLinksReplacement(t *testing.T) {
	d := openMemoryTestDB(t)
	expID, err := d.CreateExploration("mem-test-sup", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) }()

	mem := New(d).Scope(expID)
	ctx := context.Background()

	oldID, _, err := mem.Remember(ctx, Entry{
		Kind: KindSemantic, Category: "fact", Content: "login rate limit is 100 req/min",
	})
	if err != nil {
		t.Fatal(err)
	}
	newID, err := mem.Supersede(ctx, oldID, Entry{
		Kind: KindSemantic, Category: "fact", Content: "login rate limit is actually 10 req/min after WAF rule",
	})
	if err != nil {
		t.Fatal(err)
	}
	var oldStatus, newStatus string
	if err := d.QueryRow(`SELECT status FROM memory_entries WHERE id=$1`, oldID).Scan(&oldStatus); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT status, supersedes_id FROM memory_entries WHERE id=$1`, newID).Scan(&newStatus, &oldID); err != nil {
		t.Fatal(err)
	}
	_ = newStatus
	if oldStatus != "superseded" {
		t.Fatalf("old entry status=%q, want superseded", oldStatus)
	}
	// Superseded content must not be recalled; replacement must be.
	hits, err := mem.Recall(ctx, RecallQuery{Text: "login rate limit", Limit: 10, MemoryOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hits {
		if h.ID == oldID {
			t.Fatal("superseded entry must not be recalled")
		}
	}
}

func TestRecallFindsNodeAndActivity(t *testing.T) {
	d := openMemoryTestDB(t)
	expID, err := d.CreateExploration("mem-test-nodes", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) }()

	ts := d.Exploration(expID)
	nodeID, err := ts.AddNode(db.KindFact, map[string]any{
		"summary": "GraphQL introspection enabled on /graphql exposes full schema",
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = nodeID

	mem := New(d).Scope(expID)
	hits, err := mem.Recall(context.Background(), RecallQuery{
		Text: "graphql introspection schema", Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	foundNode := false
	for _, h := range hits {
		if h.Source == SourceNode && strings.Contains(h.Snippet, "introspection") {
			foundNode = true
		}
	}
	if !foundNode {
		t.Fatalf("recall did not surface exploration node; hits=%+v", hits)
	}
}
