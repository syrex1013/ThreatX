package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
)

// filterToolsByWhitelist keeps only tools whose names are in the whitelist.
// It is used by lean execution to enforce an explicit worker tool surface.
func filterToolsByWhitelist(tools []actool.CoreTool, whitelist []string) []actool.CoreTool {
	if len(whitelist) == 0 {
		return tools
	}
	allowed := make(map[string]bool, len(whitelist))
	for _, name := range whitelist {
		name = strings.TrimSpace(name)
		if name != "" {
			allowed[name] = true
		}
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if tool == nil {
			continue
		}
		if allowed[tool.Name()] {
			out = append(out, tool)
		}
	}
	return out
}

// applyToolOutputCap truncates a tool result to at most maxBytes bytes on a
// valid UTF-8 boundary. maxBytes<=0 leaves the value unchanged.
func applyToolOutputCap(result string, maxBytes int) string {
	if maxBytes <= 0 || len(result) <= maxBytes {
		return result
	}
	cut := maxBytes
	for cut > 0 && !isUTF8Start(result[cut]) {
		cut--
	}
	// Keep the notice separate from the byte budget so the cap remains a true
	// upper bound even for short limits.
	notice := fmt.Sprintf("\n…(truncated; %d-byte lean cap)", maxBytes)
	if cut > len(notice) {
		cut -= len(notice)
		for cut > 0 && !isUTF8Start(result[cut]) {
			cut--
		}
	}
	return result[:cut] + notice
}

func isUTF8Start(b byte) bool { return b&0xC0 != 0x80 }

// trimLeanOverview removes verbose sections and bounds list fields before the
// worker prompt is rendered in lean mode.
func trimLeanOverview(data map[string]any) {
	if data == nil {
		return
	}
	delete(data, "cold_digests")
	delete(data, "cold_digests_more")
	delete(data, "cold_digest_instruction")
	delete(data, "coverage")
	delete(data, "planning_continuations")
	delete(data, "planning_continuations_error")
	for key, limit := range map[string]int{
		"recent_facts":        6,
		"recent_done_intents": 3,
		"open_intents":        6,
		"assets":              8,
	} {
		if items, ok := data[key].([]map[string]any); ok && len(items) > limit {
			data[key] = items[:limit]
		}
	}
}

// fastLeaseWaitSeconds bounds wait_for_lease in fast_ctf mode.
const fastLeaseWaitSeconds = 15

type fastLeaseTool struct {
	actool.CoreTool
	maxWaitS int
}

func (f fastLeaseTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var args map[string]any
	if len(in) > 0 && json.Unmarshal(in, &args) == nil && args != nil {
		cur, _ := args["max_wait_s"].(float64)
		if cur <= 0 || cur > float64(f.maxWaitS) {
			args["max_wait_s"] = f.maxWaitS
			if b, err := json.Marshal(args); err == nil {
				in = b
			}
		}
	}
	return f.CoreTool.Call(ctx, in, tc)
}

// applyFastCTFToolCaps shortens server-side lease waits without touching scope
// or target-gate enforcement.
func applyFastCTFToolCaps(tools []actool.CoreTool, fast bool) []actool.CoreTool {
	if !fast {
		return tools
	}
	out := make([]actool.CoreTool, len(tools))
	for i, tool := range tools {
		if tool != nil && tool.Name() == "wait_for_lease" {
			out[i] = fastLeaseTool{CoreTool: tool, maxWaitS: fastLeaseWaitSeconds}
			continue
		}
		out[i] = tool
	}
	return out
}

// ModeTools returns the execution-mode tools (jepa_hint, set_task_mode). They
// are appended by worker/planner when building their tool list.
func (t *ToolSet) ModeTools() []actool.CoreTool {
	return []actool.CoreTool{t.jepaHintTool(), t.setTaskModeTool()}
}

// jepaHintTool asks the local, opt-in JEPA sidecar for advisory hints. Results
// are untrusted suggestions only: never scope/C2/execution authority.
func (t *ToolSet) jepaHintTool() actool.CoreTool {
	return readTool("jepa_hint",
		"Ask the local opt-in JEPA world-model sidecar for advisory hints from a redacted task snapshot. Answer-only: hints are untrusted suggestions and never authorize scope, target actions, C2 or execution.",
		obj(map[string]any{
			"question": str("optional question to guide the advisory hint"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Question string `json:"question"`
			}
			if len(in) > 0 {
				if err := json.Unmarshal(in, &req); err != nil {
					return actool.Errorf("invalid input: " + err.Error()), nil
				}
			}
			if jepaAdvisorFrom(ctx) == nil {
				return actool.Text("JEPA is disabled or not configured on this run (opt-in via THREATX_JEPA_ENABLED=1 and a loopback THREATX_JEPA_URL). Proceed without it."), nil
			}
			intent := ""
			if t != nil && t.worker == "worker" {
				intent = "worker intent"
			}
			text, err := callJEPAHint(ctx, t.taskID, t.as, t.ts, t.worker, intent, req.Question)
			if err != nil {
				return actool.Errorf("jepa_hint failed (advisory only; continue without it): " + err.Error()), nil
			}
			if strings.TrimSpace(text) == "" {
				return actool.Text("JEPA returned no advisory hints."), nil
			}
			return actool.Text(text), nil
		})
}

// setTaskModeTool persists a task-scoped execution mode change (fast_ctf,
// lean, skip_goal_decomposition, output cap, escalation policy).
func (t *ToolSet) setTaskModeTool() actool.CoreTool {
	return writeTool("set_task_mode",
		"Read or update this task's execution mode (fast_ctf, lean, skip_goal_decomposition, lean tool whitelist/output cap, stall escalation profiles). Task-scoped; applies to subsequent planner/worker runs and preserves scope/target gate/audit.",
		obj(map[string]any{
			"action":                     map[string]any{"type": "string", "enum": []string{"get", "set"}, "description": "get current mode or set a new one"},
			"mode":                       str("standard, fast_ctf or lean"),
			"fast_ctf":                   map[string]any{"type": "boolean"},
			"skip_goal_decomposition":    map[string]any{"type": "boolean"},
			"seed_goals":                 map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"lean":                       map[string]any{"type": "boolean"},
			"lean_tool_whitelist":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"lean_tool_output_bytes":     map[string]any{"type": "integer"},
			"escalation_profile_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"stall_escalation_threshold": map[string]any{"type": "integer"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t == nil || t.as == nil || t.taskID <= 0 {
				return actool.Errorf("set_task_mode requires a task context"), nil
			}
			var req struct {
				Action                   string   `json:"action"`
				Mode                     string   `json:"mode"`
				FastCTF                  *bool    `json:"fast_ctf"`
				SkipGoalDecomposition    *bool    `json:"skip_goal_decomposition"`
				SeedGoals                []string `json:"seed_goals"`
				Lean                     *bool    `json:"lean"`
				LeanToolWhitelist        []string `json:"lean_tool_whitelist"`
				LeanToolOutputBytes      int      `json:"lean_tool_output_bytes"`
				EscalationProfileIDs     []int64  `json:"escalation_profile_ids"`
				StallEscalationThreshold int      `json:"stall_escalation_threshold"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(req.Action)) {
			case "get":
				rec, err := t.as.GetTaskExecutionMode(t.taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if rec == nil {
					return actool.Text(`{"mode":"standard","options":{}}`), nil
				}
				b, _ := json.MarshalIndent(rec, "", "  ")
				return actool.Text(string(b)), nil
			case "set":
				existing, err := t.as.GetTaskExecutionMode(t.taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				mode := strings.ToLower(strings.TrimSpace(req.Mode))
				opts := db.TaskModeOptions{}
				if existing != nil {
					if mode == "" {
						mode = existing.Mode
					}
					opts = existing.Options
				}
				switch mode {
				case db.TaskModeFastCTF:
					opts.FastCTF = true
				case db.TaskModeLean:
					opts.Lean = true
				case db.TaskModeStandard:
					opts.FastCTF = false
					opts.Lean = false
				}
				if req.FastCTF != nil {
					opts.FastCTF = *req.FastCTF
					if !*req.FastCTF && mode == db.TaskModeFastCTF {
						mode = db.TaskModeStandard
					}
				}
				if req.Lean != nil {
					opts.Lean = *req.Lean
					if !*req.Lean && mode == db.TaskModeLean {
						mode = db.TaskModeStandard
					}
				}
				if req.SkipGoalDecomposition != nil {
					opts.SkipGoalDecomposition = *req.SkipGoalDecomposition
				}
				if len(req.SeedGoals) > 0 {
					opts.SeedGoals = req.SeedGoals
				}
				if len(req.LeanToolWhitelist) > 0 {
					opts.LeanToolWhitelist = req.LeanToolWhitelist
				}
				if req.LeanToolOutputBytes > 0 {
					opts.LeanToolOutputBytes = req.LeanToolOutputBytes
				}
				if len(req.EscalationProfileIDs) > 0 {
					opts.EscalationProfileIDs = req.EscalationProfileIDs
				}
				if req.StallEscalationThreshold > 0 {
					opts.StallEscalationThreshold = req.StallEscalationThreshold
				}
				rec, err := t.as.SaveTaskExecutionMode(t.taskID, mode, opts)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				b, _ := json.MarshalIndent(rec, "", "  ")
				return actool.Text("saved; applies to subsequent runs\n" + string(b)), nil
			default:
				return actool.Errorf("action must be get or set"), nil
			}
		})
}
