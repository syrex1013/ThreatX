package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/oob"
)

// secondOrderTool issues unique canary markers to plant in persisted
// user-controlled inputs (profile fields, webhooks, filenames, comments) and
// lists markers/correlations observed later in other contexts.
func (t *ToolSet) secondOrderTool() actool.CoreTool {
	return writeTool("second_order",
		"Plant and track unique second-order canary markers. Action `issue` returns a marker to store in user-controlled input (profile field, webhook, filename, comment) so the proxy can correlate when it later appears in another endpoint, admin view or background job. Action `list` returns this task's markers.",
		obj(map[string]any{
			"action":  map[string]any{"type": "string", "enum": []string{"issue", "list"}, "description": "issue a canary marker or list this task's markers"},
			"context": str("where the marker will be stored, e.g. 'profile.display_name' or 'webhook.url'"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("second_order requires a task context"), nil
			}
			var a struct {
				Action  string `json:"action"`
				Context string `json:"context"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			reg := oob.DefaultCanaryRegistry()
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "issue":
				c, err := reg.Issue(t.taskID, a.Context)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"marker": c.Marker, "context": c.Context,
					"instruction": "store this exact marker in the target input; the recording proxy auto-correlates it when it reappears",
				})
			case "list":
				return jsonResult(map[string]any{"canaries": reg.List(t.taskID)})
			default:
				return actool.Errorf("action must be issue or list"), nil
			}
		})
}
