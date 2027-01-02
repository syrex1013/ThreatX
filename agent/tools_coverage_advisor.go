package agent

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
)

// coverageAdvisorTool surfaces untested WSTG technique families, unexamined
// mandatory risk classes and coverage gaps as prioritized next intents.
func (t *ToolSet) coverageAdvisorTool() actool.CoreTool {
	return readTool("coverage_advisor",
		"Blind-spot coverage advisor: combines this task's coverage ledger with the WSTG taxonomy and returns prioritized missing risk classes, coverage gaps and untested technique families (with proposed intents). Use before planning when the task looks covered, or to pick the next highest-EV test family.",
		obj(map[string]any{}, ""),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("coverage_advisor requires a task context"), nil
			}
			advice, err := t.as.CoverageAdvice(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(advice)
		})
}
