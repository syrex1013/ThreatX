package report

import (
	"strings"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

func TestTemplateMarkdown(t *testing.T) {
	cvss := 8.1
	rep := &db.Report{
		Title: "Pentest", TargetName: "example.com", TesterName: "Ada", TesterEmail: "ada@example.com",
		ScopeURLs: "https://example.com/\nhttps://api.example.com/", AuthNote: "user / pass",
		Methodology: "OWASP", PlanningText: "plan", AdditionalNotes: "note one\n- note two",
	}
	md := TemplateMarkdown(TemplateInput{
		Report: rep, GeneratedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
		Findings: []*db.DBFinding{{
			Name: "SQL Injection", VulnClass: "A1:2017 Injection", Severity: "high",
			Summary: "desc", Evidence: "ev", Report: "test case body",
			CvssScore: &cvss, Asvs: "V5", ExploitationConditions: "cond", Remediation: "fix first line\nmore",
		}},
	})
	for _, want := range []string{
		"# Web Application Penetration Test Report", "## example.com", "**Date:** 2026-01-02",
		"**Tester:** Ada (ada@example.com)", "**HTTP Basic Auth:**", "## 1. Summary", "### Planning",
		"### Findings Summary", "| 3.1 | A1:2017 Injection | SQL Injection | High |",
		"## 2. Risk Handling Recommendations", "The decision whether to take mitigating actions should be made by the client.",
		"## 3. Vulnerabilities", "### 3.1. SQL Injection", "**8.1**", "Exploitation conditions",
		"**Vulnerability description:**", "**Test case:**", "test case body",
		"## 4. Additional Notes", "- note one", "- note two",
		"## 5. Remediation Priority", "This sprint", "fix first line",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q\n---\n%s", want, md)
		}
	}
}
