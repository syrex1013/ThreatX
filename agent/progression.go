package agent

import (
	"context"
	"fmt"

	"github.com/syrex1013/ThreatX/db"
)

// ProgressionHeader renders the evidence-gated progression stage and the next
// stage's evidence requirement for the top of planner situational context.
func ProgressionHeader(ctx context.Context, ts *db.ExplorationStore, taskID int64) string {
	if ts == nil || ts.DB() == nil {
		return ""
	}
	if taskID <= 0 {
		if id, err := ts.TaskID(); err == nil {
			taskID = id
		}
	}
	if taskID <= 0 {
		return ""
	}
	st, err := ts.DB().ComputeProgression(ctx, taskID)
	if err != nil || st == nil {
		return ""
	}
	if st.NextStage != "" {
		return fmt.Sprintf("PROGRESSION: stage=%s; next=%s requires: %s\n", st.Stage, st.NextStage, st.NextRequirement)
	}
	return fmt.Sprintf("PROGRESSION: stage=%s (%s)\n", st.Stage, st.NextRequirement)
}
