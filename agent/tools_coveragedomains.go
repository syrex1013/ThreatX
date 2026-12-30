package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
)

// coverageDomainsTool auto-parses free-text facts or finding summaries onto the
// nine-domain coverage matrix and records or reads the cells. It never treats
// absence as coverage.
func (t *ToolSet) coverageDomainsTool() actool.CoreTool {
	return writeTool("coverage_domains",
		"Map free-text facts or finding summaries onto the nine vulnerability domains (sqli, xss, idor, ssrf, rce, lfi, xxe, csrf, upload) and record or read this task's per-asset coverage matrix. Actions: `classify` (parse text, no write), `record` (classify and store a cell for an asset), `list` (read cells), `missing` (domains with no cell for an asset). Absence is never treated as coverage.",
		obj(map[string]any{
			"action":   map[string]any{"type": "string", "enum": []string{"classify", "record", "list", "missing"}, "description": "what to do"},
			"text":     str("free-text fact or finding summary to classify (classify/record)"),
			"asset_id": intp("asset id the cell belongs to (record/missing)"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("coverage_domains requires a task context"), nil
			}
			var a struct {
				Action  string `json:"action"`
				Text    string `json:"text"`
				AssetID int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "classify":
				b, _ := json.MarshalIndent(ClassifyCoverageText(a.Text), "", "  ")
				return actool.Text(string(b)), nil
			case "record":
				matches := ClassifyCoverageText(a.Text)
				if len(matches) == 0 {
					return actool.Text("no domain matched; nothing recorded"), nil
				}
				for _, m := range matches {
					if err := t.as.UpsertCoverageDomain(t.taskID, a.AssetID, m.Domain, []string{a.Text}, m.Evidence); err != nil {
						return actool.Errorf(err.Error()), nil
					}
				}
				b, _ := json.MarshalIndent(matches, "", "  ")
				return actool.Text("recorded:\n" + string(b)), nil
			case "list":
				rows, err := t.as.ListCoverageDomains(t.taskID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				b, _ := json.MarshalIndent(rows, "", "  ")
				return actool.Text(string(b)), nil
			case "missing":
				missing, err := t.as.MissingCoverageDomains(t.taskID, a.AssetID, db.DefaultCoverageDomains)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				b, _ := json.MarshalIndent(missing, "", "  ")
				return actool.Text(string(b)), nil
			default:
				return actool.Errorf("action must be classify, record, list or missing"), nil
			}
		})
}
