package memory

import (
	"context"
	"strings"
	"testing"
)

func TestCompanyMemoryDedupAndRecall(t *testing.T) {
	d := openMemoryTestDB(t)
	ctx := context.Background()
	var companyID int64
	if err := d.QueryRowContext(ctx, `INSERT INTO companies(name, nkey) VALUES (md5(random()::text), md5(random()::text)) RETURNING id`).Scan(&companyID); err != nil {
		t.Skipf("companies insert unavailable: %v", err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, companyID) }()

	c := New(d).Company(companyID)
	id1, ins, err := c.Remember(ctx, Entry{Kind: KindSemantic, Category: "dead_end", Title: "api.dead", Content: "api.example.com is NXDOMAIN, do not re-probe"})
	if err != nil || !ins {
		t.Fatalf("remember: id=%d inserted=%v err=%v", id1, ins, err)
	}
	id2, ins2, err := c.Remember(ctx, Entry{Kind: KindSemantic, Category: "dead_end", Content: "  API.EXAMPLE.COM is nxdomain, do not re-probe "})
	if err != nil || ins2 || id2 != id1 {
		t.Fatalf("dedup: id=%d inserted=%v err=%v", id2, ins2, err)
	}
	hits, err := c.Recall(ctx, RecallQuery{Text: "API.EXAMPLE.COM is nxdomain, do not re-probe", Limit: 5})
	if err != nil {
		t.Fatalf("recall: %v", err)
	}
	if len(hits) == 0 || !strings.Contains(strings.ToLower(hits[0].Snippet), "nxdomain") {
		t.Fatalf("recall misses company memory: %+v", hits)
	}
	// A different company must not see it.
	other := New(d).Company(companyID + 999999)
	if hits2, err := other.Recall(ctx, RecallQuery{Text: "nxdomain", Limit: 5}); err != nil || len(hits2) != 0 {
		t.Fatalf("company isolation broken: hits=%+v err=%v", hits2, err)
	}
}

func TestDistillTaskPromotesToCompanyScope(t *testing.T) {
	d := openMemoryTestDB(t)
	ctx := context.Background()
	expID, err := d.CreateExploration("distill-test", "test")
	if err != nil {
		t.Fatal(err)
	}
	var companyID, taskID int64
	if err := d.QueryRowContext(ctx, `INSERT INTO companies(name, nkey) VALUES (md5(random()::text), md5(random()::text)) RETURNING id`).Scan(&companyID); err != nil {
		t.Skipf("companies insert unavailable: %v", err)
	}
	if err := d.QueryRowContext(ctx, `INSERT INTO tasks(name, description, goal, exploration_id, status) VALUES ('distill', 'distill', 'test', $1, 'running') RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, companyID)
	}()
	if _, err := d.ExecContext(ctx, `INSERT INTO task_scope(task_id, kind, company_id, approved_by_operator) VALUES ($1,'company',$2,true)`, taskID, companyID); err != nil {
		t.Fatal(err)
	}
	mem := New(d).Scope(expID)
	if _, _, err := mem.Remember(ctx, Entry{Kind: KindSemantic, Category: "bypass", Title: "waf", Content: "admin path bypasses waf with lowercase header"}); err != nil {
		t.Fatal(err)
	}
	// ephemeral episodic must not be promoted
	if _, _, err := mem.Remember(ctx, Entry{Kind: KindEpisodic, Category: "note", Content: "temporary scratch"}); err != nil {
		t.Fatal(err)
	}
	n, err := DistillTask(ctx, d, taskID)
	if err != nil {
		t.Fatalf("distill: %v", err)
	}
	if n < 1 {
		t.Fatalf("expected promoted entries, got %d", n)
	}
	hits, err := New(d).Company(companyID).Recall(ctx, RecallQuery{Text: "waf bypass", Limit: 5})
	if err != nil || len(hits) == 0 {
		t.Fatalf("promoted memory not found: hits=%+v err=%v", hits, err)
	}
	if hitsEph, _ := New(d).Company(companyID).Recall(ctx, RecallQuery{Text: "temporary scratch", Limit: 5}); len(hitsEph) != 0 {
		t.Fatalf("episodic memory promoted: %+v", hitsEph)
	}
	// idempotent
	n2, err := DistillTask(ctx, d, taskID)
	if err != nil || n2 != 0 {
		t.Fatalf("second distill should add nothing: n=%d err=%v", n2, err)
	}
}
