package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
)

// failedAngleTool records and reads dead-end memory: approaches already tried
// and found unproductive, so later workers do not repeat them blindly.
func (t *ToolSet) failedAngleTool() actool.CoreTool {
	return writeTool("failed_angles",
		"Record or read this task's dead-end memory: approaches that were tried and failed, with the reason. Before repeating an angle, check this list. Actions: `record` (angle, reason, host), `list`.",
		obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"record", "list"}, "description": "record a failed angle or list recent ones"},
			"host":   str("optional host the angle targeted"),
			"angle":  str("the approach that was tried, e.g. 'default admin:admin on /login'"),
			"reason": str("why it failed / why it is a dead end"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("failed_angles requires a task context"), nil
			}
			var a struct {
				Action string `json:"action"`
				Host   string `json:"host"`
				Angle  string `json:"angle"`
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "record":
				if strings.TrimSpace(a.Angle) == "" {
					return actool.Errorf("angle is required"), nil
				}
				if _, err := t.as.AddFailedAngle(t.taskID, t.worker, a.Host, a.Angle, a.Reason); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text("recorded"), nil
			case "list":
				rows, err := t.as.ListFailedAngles(t.taskID, 25)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				b, _ := json.MarshalIndent(rows, "", "  ")
				return actool.Text(string(b)), nil
			default:
				return actool.Errorf("action must be record or list"), nil
			}
		})
}

// recordHostNegative immediately propagates a host-scoped negative constraint
// learned by one worker/tool (WAF block, repeated 403/404, constant gate) into
// the task-shared dead-end memory that every later worker and planner round
// reads. Best-effort and deduplicated by the caller's angle text.
func (t *ToolSet) recordHostNegative(host, angle, reason string) {
	if t == nil || t.as == nil || t.taskID <= 0 {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || strings.TrimSpace(angle) == "" {
		return
	}
	_, _ = t.as.AddFailedAngle(t.taskID, t.worker, host, angle, reason)
}

// failedAnglesContext renders a compact dead-end block for planner/worker
// prompts. Empty when nothing was recorded.
func failedAnglesContext(taskID int64, as *db.AssetStore) string {
	return failedAnglesContextForHosts(taskID, as, nil)
}

func failedAnglesContextForHosts(taskID int64, as *db.AssetStore, hosts []string) string {
	if taskID <= 0 || as == nil {
		return ""
	}
	rows, err := as.ListFailedAngles(taskID, 60)
	if err != nil || len(rows) == 0 {
		return ""
	}
	const show = 30
	var matched, global []db.FailedAngle
	for _, f := range rows {
		if len(hosts) > 0 && f.Host != "" && hostMatches(f.Host, hosts) {
			matched = append(matched, f)
		} else {
			global = append(global, f)
		}
	}
	ordered := append(matched, global...)
	if len(ordered) > show {
		ordered = ordered[:show]
	}
	var b strings.Builder
	b.WriteString("### dead-end angles & host-scoped negative constraints (shared task-wide; do not repeat blindly)\n")
	for _, f := range ordered {
		b.WriteString("- ")
		if f.Host != "" {
			b.WriteString(f.Host + ": ")
		}
		b.WriteString(f.Angle)
		if f.Reason != "" {
			b.WriteString(" — " + f.Reason)
		}
		b.WriteString("\n")
	}
	return b.String()
}
