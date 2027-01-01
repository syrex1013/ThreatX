package agent

import (
	"context"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestHarvestIntentMemoryRecordsDeadEndAndDeadHost(t *testing.T) {
	ts := guardTaskStore(t)
	var taskID int64
	if err := ts.DB().QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, ts.ID()).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	intentID, err := ts.AddNode("intent", map[string]any{"summary": "probe dead.example"}, 0, "done", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AppendActivity(db.Activity{
		NodeID: &intentID, Worker: "work#1", Kind: "tool_use", Tool: "Bash",
		Summary: "curl -sI https://dead.example",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AppendActivity(db.Activity{
		NodeID: &intentID, Worker: "work#1", Kind: "tool_result", Tool: "Bash",
		Summary: "dead.example NXDOMAIN",
	}); err != nil {
		t.Fatal(err)
	}

	HarvestIntentMemory(context.Background(), ts, ts.DB().Assets(), ts.DB(), IntentHarvestInput{
		TaskID: taskID, ExplorationID: ts.ID(), IntentID: intentID, WorkerName: "work#1",
		IntentSummary: "probe dead.example", State: "done",
	})

	rows, err := ts.DB().Assets().ListFailedAngles(taskID, 10)
	if err != nil || len(rows) == 0 {
		t.Fatalf("failed_angles missing: err=%v n=%d", err, len(rows))
	}
	dead, err := ts.DB().ListDeadHosts(taskID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range dead {
		if h.Host == "dead.example" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("dead host not recorded: %+v", dead)
	}
}
