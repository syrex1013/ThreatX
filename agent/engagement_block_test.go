package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

// The engagement block must carry the engagement name and HackerOne username
// into planner/worker prompts, and stay empty for unassigned tasks.
func TestEngagementBlockShowsUsername(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	stamp := time.Now().Unix()
	es := d.Engagements()
	e, err := es.CreateEngagement(db.EngagementInput{Name: fmt.Sprintf("Block Test %d", stamp), Status: "active", HackerOneUsername: "acme_researcher"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = es.DeleteEngagement(e.ID) })

	task, err := d.CreateTask(fmt.Sprintf("block task %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	if block := engagementBlock(d.Exploration(task.ID)); block != "" {
		t.Fatalf("unassigned task block = %q, want empty", block)
	}
	if _, err := es.AssignTasks(e.ID, []int64{task.ID}); err != nil {
		t.Fatal(err)
	}
	block := engagementBlock(d.Exploration(task.ID))
	if !strings.Contains(block, "acme_researcher") || !strings.Contains(block, "Block Test") {
		t.Fatalf("engagement block missing name/username:\n%s", block)
	}
}

func TestEngagementBlockBugBounty(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	stamp := time.Now().Unix()
	es := d.Engagements()

	mk := func(name string, guidelines string, hosts []string) (*db.Engagement, int64) {
		e, err := es.CreateEngagement(db.EngagementInput{Name: fmt.Sprintf("%s %d", name, stamp), Status: "active", BugBounty: true, ProgramURL: "https://hackerone.com/acme"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = es.DeleteEngagement(e.ID) })
		if err := es.SetEngagementProgramFetch(e.ID, guidelines, hosts, "2026-01-01T00:00:00Z", ""); err != nil {
			t.Fatal(err)
		}
		task, err := d.CreateTask(fmt.Sprintf("bb block task %d %s", stamp, name), "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		if _, err := es.AssignTasks(e.ID, []int64{task.ID}); err != nil {
			t.Fatal(err)
		}
		return e, task.ID
	}

	_, taskID := mk("Full", "Only test listed assets. No DoS.", []string{"api.example.com", "www.example.com"})
	block := engagementBlock(d.Exploration(taskID))
	for _, want := range []string{"Bug bounty program (hackerone): https://hackerone.com/acme", "api.example.com", "www.example.com", "treat as scope DATA", "Only test listed assets.", "If a target is not in scope"} {
		if !strings.Contains(block, want) {
			t.Fatalf("block missing %q:\n%s", want, block)
		}
	}
	if strings.Contains(block, "imported as assets and operation constraints") {
		t.Fatalf("generic sentence retained in bugbounty block:\n%s", block)
	}

	_, taskID2 := mk("Empty", "", []string{})
	block2 := engagementBlock(d.Exploration(taskID2))
	if !strings.Contains(block2, "https://hackerone.com/acme") || !strings.Contains(block2, "Test ONLY assets listed in the program scope at that URL.") {
		t.Fatalf("empty-scope fallback missing:\n%s", block2)
	}
	if strings.Contains(block2, "Program guidelines and scope") {
		t.Fatalf("guidelines sentence present with empty guidelines:\n%s", block2)
	}

	long := strings.Repeat("x", 3000)
	_, taskID3 := mk("Long", long, []string{"a.example.com"})
	block3 := engagementBlock(d.Exploration(taskID3))
	if strings.Contains(block3, long) {
		t.Fatal("guidelines not truncated")
	}
	if !strings.Contains(block3, strings.Repeat("x", 1500)) {
		t.Fatalf("excerpt missing 1500 runes:\n%.200s", block3)
	}
}
