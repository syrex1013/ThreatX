package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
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
	e, err := es.CreateEngagement(fmt.Sprintf("Block Test %d", stamp), "", "active", "acme_researcher", nil, nil, nil)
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
