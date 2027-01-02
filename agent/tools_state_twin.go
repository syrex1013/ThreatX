package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/traffic"
)

func (t *ToolSet) trafficStateTwinTool() actool.CoreTool {
	return readTool("traffic_state_twin",
		"Read the incremental per-task application/auth state-transition twin: nodes are (host, method, path_template, role, status_class); edges are causal transitions linked by shared identifiers within a session. Actions: summary, transitions, untested_skips (workflow transitions not yet exercised), object_lifecycle (create/read/update/delete coverage per object id). No active requests are sent.",
		obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"summary", "transitions", "untested_skips", "object_lifecycle"}, "description": "which view to read"},
			"limit":  intp("maximum rows for transitions/untested_skips (default 20)"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action string `json:"action"`
				Limit  int    `json:"limit"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			if action == "" {
				action = "summary"
			}
			if t.traffic == nil {
				return actool.Errorf("traffic_state_twin requires the traffic store"), nil
			}
			st := t.traffic.StateTwin()
			switch action {
			case "summary":
				return jsonResult(st.Summary(t.taskID))
			case "transitions":
				return jsonResult(map[string]any{"transitions": st.Transitions(t.taskID, a.Limit)})
			case "untested_skips":
				return jsonResult(map[string]any{"untested_skips": st.UntestedSkips(t.taskID, a.Limit)})
			case "object_lifecycle":
				return jsonResult(map[string]any{"object_lifecycle": st.ObjectLifecycle(t.taskID)})
			default:
				return actool.Errorf("action must be summary, transitions, untested_skips, or object_lifecycle"), nil
			}
		})
}

// stateTwinContext renders the top 5 untested workflow transitions for the
// planner situational context.
func stateTwinContext(tr *traffic.Traffic, taskID int64) string {
	if tr == nil || taskID <= 0 {
		return ""
	}
	skips := tr.StateTwin().UntestedSkips(taskID, 5)
	if len(skips) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Top untested workflow transitions from the traffic state twin:\n")
	for _, s := range skips {
		fmt.Fprintf(&b, "- %s -> %s (%s)\n", s.From, s.To, s.Reason)
	}
	return strings.TrimRight(b.String(), "\n")
}
