package agent

import (
	"encoding/json"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestGapChainsSurfaceAndEVBoost(t *testing.T) {
	ts := guardTaskStore(t)
	taskID, _ := ts.TaskID()
	t.Cleanup(func() {
		_, _ = ts.DB().Exec(`DELETE FROM settings WHERE key=$1`, "task_discovery_budget_ratio_"+itoa64(taskID))
	})
	_, _ = ts.DB().Exec(`DELETE FROM settings WHERE key=$1`, "task_discovery_budget_ratio_"+itoa64(taskID))
	_ = ts.DB().SetSetting("task_discovery_budget_ratio_"+itoa64(taskID), "1.0")
	if _, err := ts.AddGoal(map[string]any{"text": "read the secret object"}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddNode(db.KindFact, map[string]any{
		"subtype": db.FactSubtypeCapability, "status": "required", "holder": "attacker",
		"verb": "read", "object": "secret", "evidence": "open goal requires read secret",
		"confidence": "observed",
	}, 0, "confirmed", "planner", nil); err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(ts, "planner")
	ov := tsx.graphOverviewData()
	chainsRaw, ok := ov["gap_chains"]
	if !ok {
		t.Fatalf("graph_overview missing gap_chains: %+v", ov)
	}
	b, _ := json.Marshal(chainsRaw)
	if !json.Valid(b) || len(b) == 0 {
		t.Fatalf("invalid gap_chains: %s", b)
	}
	res := callGuardTool(t, tsx.addIntent(), `{"summary":"Exploit auth bypass to read the secret object from API","asset_ids":[1]}`)
	if res.IsError {
		t.Fatalf("add intent failed: %s", res.Flatten())
	}
	nodes, _ := ts.ListByKind(db.KindIntent, 5)
	if len(nodes) == 0 {
		t.Fatal("no intent created")
	}
	var payload map[string]any
	_ = json.Unmarshal(nodes[0].Payload, &payload)
	if boost, _ := payload["ev_boost"].(float64); boost <= 1.0 {
		t.Fatalf("expected gap-chain ev_boost > 1, payload=%v", payload)
	}
	if id, _ := payload["gap_chain_id"].(string); id == "" {
		t.Fatalf("expected gap_chain_id, payload=%v", payload)
	}
}

func TestTechniquePrecisionBiasAppliedToIntentScore(t *testing.T) {
	ts := guardTaskStore(t)
	taskID, _ := ts.TaskID()
	t.Cleanup(func() {
		_, _ = ts.DB().Exec(`DELETE FROM settings WHERE key=$1`, "task_discovery_budget_ratio_"+itoa64(taskID))
	})
	_, _ = ts.DB().Exec(`DELETE FROM settings WHERE key=$1`, "task_discovery_budget_ratio_"+itoa64(taskID))
	_ = ts.DB().SetSetting("task_discovery_budget_ratio_"+itoa64(taskID), "1.0")
	var fid int64
	if err := ts.DB().QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status,verification_status)
		VALUES($1,'sqli','SQL injection','confirmed sqli in search','high','confirmed','verified') RETURNING id`, taskID).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = ts.DB().Exec(`DELETE FROM findings WHERE id=$1`, fid) })
	v, total, mult := ts.DB().TechniquePrecision(t.Context(), "sqli")
	if v != 1 || total < 1 || mult <= 1.0 || mult > 1.3 {
		t.Fatalf("unexpected precision v=%d total=%d mult=%f", v, total, mult)
	}
	tsx := NewToolSet(ts, "worker")
	res := callGuardTool(t, tsx.addIntent(), `{"summary":"Verify SQL injection in search parameter on https://app.example.test/search","asset_ids":[3]}`)
	if res.IsError {
		t.Fatalf("add intent failed: %s", res.Flatten())
	}
	nodes, _ := ts.ListByKind(db.KindIntent, 5)
	var payload map[string]any
	_ = json.Unmarshal(nodes[0].Payload, &payload)
	pb, _ := payload["precision_bias"].(float64)
	if pb <= 1.0 || pb > 1.3 {
		t.Fatalf("expected precision_bias in (1.0,1.3], payload=%v", payload)
	}
}
