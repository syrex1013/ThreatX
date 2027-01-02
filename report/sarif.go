package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// BuildSARIF renders findings as a SARIF 2.1.0 log with one rule per
// vulnerability class and one result per finding (with evidence properties and
// optional asset locations).
func BuildSARIF(findings []*db.DBFinding, assetURLs map[int64]string, toolVersion string) map[string]any {
	ruleSet := map[string]bool{}
	rules := []any{}
	results := []any{}
	for _, f := range findings {
		if f == nil {
			continue
		}
		ruleID := strings.TrimSpace(f.VulnClass)
		if ruleID == "" {
			ruleID = "unknown"
		}
		if !ruleSet[ruleID] {
			ruleSet[ruleID] = true
			rules = append(rules, map[string]any{
				"id":               ruleID,
				"name":             ruleID,
				"shortDescription": map[string]any{"text": ruleID},
				"properties":       map[string]any{"tags": []string{"security"}},
			})
		}
		level := "warning"
		switch strings.ToLower(strings.TrimSpace(f.Severity)) {
		case "critical", "high":
			level = "error"
		case "low", "info", "informational":
			level = "note"
		}
		title := strings.TrimSpace(f.Name)
		if title == "" {
			title = ruleID
		}
		msg := title
		if s := strings.TrimSpace(f.Summary); s != "" {
			msg += ": " + s
		}
		locs := []any{}
		for _, aid := range f.AssetIDs {
			if u := strings.TrimSpace(assetURLs[aid]); u != "" {
				locs = append(locs, map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]any{"uri": u}}})
			}
		}
		props := map[string]any{
			"finding_id":          f.ID,
			"severity":            f.Severity,
			"status":              f.Status,
			"verification_status": f.VerificationStatus,
			"poe_level":           f.PoELevel,
			"vuln_class":          ruleID,
		}
		if f.CvssScore != nil {
			props["cvss_score"] = *f.CvssScore
		}
		if strings.TrimSpace(f.Evidence) != "" {
			props["evidence"] = f.Evidence
		}
		result := map[string]any{
			"ruleId":     ruleID,
			"level":      level,
			"message":    map[string]any{"text": msg},
			"locations":  locs,
			"properties": props,
			"partialFingerprints": map[string]any{
				"threatxFinding/v1": fmt.Sprintf("%s:%d:%s", ruleID, f.ID, title),
			},
		}
		if f.TaskID != nil {
			result["properties"].(map[string]any)["task_id"] = *f.TaskID
		}
		results = append(results, result)
	}
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].(map[string]any)["id"].(string) < rules[j].(map[string]any)["id"].(string)
	})
	if toolVersion == "" {
		toolVersion = "dev"
	}
	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "ThreatX", "version": toolVersion, "rules": rules}},
			"results": results,
		}},
	}
}
