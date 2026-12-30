package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/harness"
	"github.com/syrex1013/ThreatX/db"
)

// A round that ends with open goals, no dispatchable work, and no registered
// wait must salvage a wait from existing prerequisites (here: a paused
// intent) instead of failing with PlanningNoProgressError.
func TestCheckPlanningProgressSalvagesWait(t *testing.T) {
	s := guardTaskStore(t)
	addGuardNode(t, s, db.KindGoal, map[string]any{"text": "goal one"}, "open")
	intentID := addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "paused step"}, "paused")

	before := db.PlanningSnapshot{OpenGoals: 1}
	p := &Planner{}
	tsx := NewToolSet(s, "planner")
	err := p.checkPlanningProgress(context.Background(), s, tsx, before, harness.ReasonCompleted, false, nil)
	if err != nil {
		t.Fatalf("salvage should register a wait, got error: %v", err)
	}
	prog, err := s.PlanningProgress(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if prog.State != "waiting" {
		t.Fatalf("planning state = %q, want waiting (reason %q)", prog.State, prog.Reason)
	}

	// Without any prerequisite at all the round still fails (no invented wait).
	s2 := guardTaskStore(t)
	addGuardNode(t, s2, db.KindGoal, map[string]any{"text": "goal only"}, "open")
	err = p.checkPlanningProgress(context.Background(), s2, NewToolSet(s2, "planner"), db.PlanningSnapshot{OpenGoals: 1}, harness.ReasonCompleted, false, nil)
	if err == nil {
		t.Fatal("expected no-progress error when nothing exists to wait on")
	}
	_ = intentID
}
