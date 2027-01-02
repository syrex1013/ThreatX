package report

import (
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestBuildSARIF(t *testing.T) {
	tid := int64(7)
	cvss := 9.1
	out := BuildSARIF([]*db.DBFinding{
		{ID: 1, TaskID: &tid, VulnClass: "sqli", Name: "SQL injection", Severity: "high", Summary: "union dump", Evidence: "quote", VerificationStatus: "verified", PoELevel: 3, CvssScore: &cvss, AssetIDs: []int64{9}},
		{ID: 2, VulnClass: "info", Name: "Banner", Severity: "low", Status: "ignored"},
	}, map[int64]string{9: "https://app.test/search"}, "1.2.3")
	if out["version"] != "2.1.0" {
		t.Fatalf("version: %v", out["version"])
	}
	runs := out["runs"].([]any)
	run := runs[0].(map[string]any)
	results := run["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results = %d", len(results))
	}
	r0 := results[0].(map[string]any)
	if r0["ruleId"] != "sqli" || r0["level"] != "error" {
		t.Fatalf("result 0: %+v", r0)
	}
	locs := r0["locations"].([]any)
	if len(locs) != 1 {
		t.Fatalf("locations: %+v", locs)
	}
	rules := run["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("rules = %d", len(rules))
	}
}
