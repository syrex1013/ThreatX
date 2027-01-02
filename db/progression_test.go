package db

import (
	"context"
	"testing"
)

func TestProgressionLadderAndRegression(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("progression", "find a vulnerability", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ctx := context.Background()
	st, err := d.ComputeProgression(ctx, task.ID)
	if err != nil || st.Stage != StageDiscovery {
		t.Fatalf("initial stage=%+v err=%v", st, err)
	}
	// Anchor + route/auth model => validation.
	es := d.Exploration(task.ExplorationID)
	origin, _ := es.OriginFactID()
	assetID, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://prog.example.test", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Anchor(origin, assetID); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertRouteCatalog(task.ID, []RouteCatalogEntry{{Method: "GET", URL: "https://prog.example.test/login", Source: "test", Confidence: "high"}}); err != nil {
		t.Fatal(err)
	}
	st, _ = d.ComputeProgression(ctx, task.ID)
	if st.Stage != StageValidation {
		t.Fatalf("want validation got %s (%+v)", st.Stage, st.Evidence)
	}
	// Verified finding => verification.
	rec, err := es.RecordFinding(ctx, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "sqli", Name: "SQLi", Severity: "high", Summary: "sqli", Worker: "w"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(rec.FindingID, VerificationVerified, 3, "verified"); err != nil {
		t.Fatal(err)
	}
	st, _ = d.ComputeProgression(ctx, task.ID)
	if st.Stage != StageVerification {
		t.Fatalf("want verification got %s", st.Stage)
	}
	// Goal met => impact.
	goalID, err := es.AddGoal(map[string]any{"text": "prove sqli"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Link(rec.NodeID, RelProves, goalID); err != nil {
		t.Fatal(err)
	}
	if err := es.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	st, _ = d.ComputeProgression(ctx, task.ID)
	if st.Stage != StageImpact {
		t.Fatalf("want impact got %s", st.Stage)
	}
	// Regression: finding fixed reopens solely-dependent goal and stage drops.
	if _, err := d.SetFindingStatus(rec.FindingID, FindingFixed); err != nil {
		t.Fatal(err)
	}
	reopened, found, err := d.ReopenGoalsForFinding(ctx, rec.FindingID, "retest returned fixed")
	if err != nil || !found || reopened != 1 {
		t.Fatalf("reopened=%d found=%v err=%v", reopened, found, err)
	}
	n, _ := es.GetNode(goalID)
	if n.State != "open" {
		t.Fatalf("goal state=%s want open", n.State)
	}
	st, _ = d.ComputeProgression(ctx, task.ID)
	if st.Stage == StageImpact {
		t.Fatalf("stage must regress after fix, got %s", st.Stage)
	}
}
