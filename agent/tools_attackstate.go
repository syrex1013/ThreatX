package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
)

// attackStateTool records and reads the per-host pivot map. The map persists
// for the task lifetime and is never evicted; entries are merged and
// deduplicated. It records what the worker proved, never guesses.
func (t *ToolSet) attackStateTool() actool.CoreTool {
	return writeTool("attack_state",
		"Record or read this task's per-host attack state: proven accesses, recovered accounts, discovered non-web services and host-to-host pivot paths. State persists for the whole run and is never evicted. Actions: `record` (merge one host's entries), `list` (all hosts), `get` (one host). Only record what you actually proved; a guess is not a pivot.",
		obj(map[string]any{
			"action":          map[string]any{"type": "string", "enum": []string{"record", "list", "get"}, "description": "record merges entries into a host; list returns every host; get returns one host"},
			"host":            str("target host for record/get"),
			"proven_accesses": str("JSON array of proven access entries, e.g. [{\"method\":\"ssh\",\"credential\":\"user:pass\"}]"),
			"accounts":        str("JSON array of recovered accounts"),
			"services":        str("JSON array of discovered non-web services"),
			"pivots":          str("JSON array of host-to-host pivot paths"),
			"note":            str("optional short description of what changed, recorded as the event"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("attack_state requires a task context"), nil
			}
			var a struct {
				Action         string `json:"action"`
				Host           string `json:"host"`
				ProvenAccesses string `json:"proven_accesses"`
				Accounts       string `json:"accounts"`
				Services       string `json:"services"`
				Pivots         string `json:"pivots"`
				Note           string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "record":
				if strings.TrimSpace(a.Host) == "" {
					return actool.Errorf("host is required for record"), nil
				}
				patch := db.AttackStatePatch{Kind: "update", Event: map[string]any{"note": a.Note}}
				var err error
				if patch.Accesses, err = parseAnyList(a.ProvenAccesses); err != nil {
					return actool.Errorf("proven_accesses: " + err.Error()), nil
				}
				if patch.Accounts, err = parseAnyList(a.Accounts); err != nil {
					return actool.Errorf("accounts: " + err.Error()), nil
				}
				if patch.Services, err = parseAnyList(a.Services); err != nil {
					return actool.Errorf("services: " + err.Error()), nil
				}
				if patch.Pivots, err = parseAnyList(a.Pivots); err != nil {
					return actool.Errorf("pivots: " + err.Error()), nil
				}
				if err := t.as.UpsertAttackState(t.taskID, a.Host, patch); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text("recorded"), nil
			case "list":
				states, err := t.as.ListAttackStates(t.taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				b, _ := json.MarshalIndent(states, "", "  ")
				return actool.Text(string(b)), nil
			case "get":
				if strings.TrimSpace(a.Host) == "" {
					return actool.Errorf("host is required for get"), nil
				}
				st, err := t.as.GetAttackState(t.taskID, a.Host)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if st == nil {
					return actool.Text("no state recorded for " + a.Host), nil
				}
				b, _ := json.MarshalIndent(st, "", "  ")
				return actool.Text(string(b)), nil
			default:
				return actool.Errorf("action must be record, list or get"), nil
			}
		})
}

func parseAnyList(raw string) ([]any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// attackStateContext renders a compact per-host state block for planner and
// worker prompts. Empty when the task has no recorded state.
func attackStateContext(taskID int64, as *db.AssetStore) string {
	return attackStateContextForHosts(taskID, as, nil)
}

func attackStateContextForHosts(taskID int64, as *db.AssetStore, hosts []string) string {
	if taskID <= 0 || as == nil {
		return ""
	}
	states, err := as.ListAttackStates(taskID)
	if err != nil || len(states) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("### attack_state (proven pivot map)\n")
	for _, st := range states {
		if !hostMatches(st.Host, hosts) {
			continue
		}
		fmt.Fprintf(&b, "- host %s: accesses=%d accounts=%d services=%d pivots=%d\n",
			st.Host, len(st.Accesses), len(st.Accounts), len(st.Services), len(st.Pivots))
	}
	if b.Len() == len("### attack_state (proven pivot map)\n") {
		return ""
	}
	return b.String()
}
