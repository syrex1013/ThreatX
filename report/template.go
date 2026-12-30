package report

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/syrex1013/ThreatX/db"
)

// TemplateInput bundles a stored report with its findings for rendering.
type TemplateInput struct {
	Report      *db.Report
	Findings    []*db.DBFinding
	GeneratedAt time.Time
}

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

func titleSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// TemplateMarkdown renders a stored report following the pentest template skeleton.
func TemplateMarkdown(in TemplateInput) string {
	r := in.Report
	var b strings.Builder

	b.WriteString("# Web Application Penetration Test Report\n")
	target := strings.TrimSpace(r.TargetName)
	if target == "" {
		target = r.Title
	}
	fmt.Fprintf(&b, "## %s\n\n", target)

	date := ""
	if r.ReportDate != nil && strings.TrimSpace(*r.ReportDate) != "" {
		date = *r.ReportDate
	} else {
		date = in.GeneratedAt.Format("2006-01-02")
	}
	fmt.Fprintf(&b, "**Date:** %s  \n", date)
	if strings.TrimSpace(r.TesterName) != "" || strings.TrimSpace(r.TesterEmail) != "" {
		tester := strings.TrimSpace(r.TesterName)
		if strings.TrimSpace(r.TesterEmail) != "" {
			if tester != "" {
				tester += " (" + strings.TrimSpace(r.TesterEmail) + ")"
			} else {
				tester = strings.TrimSpace(r.TesterEmail)
			}
		}
		fmt.Fprintf(&b, "**Tester:** %s  \n", tester)
	}
	if strings.TrimSpace(r.ClientName) != "" {
		fmt.Fprintf(&b, "**Client:** %s  \n", strings.TrimSpace(r.ClientName))
	}
	if strings.TrimSpace(r.ScopeURLs) != "" {
		b.WriteString("**Scope:**\n")
		for _, line := range strings.Split(strings.TrimSpace(r.ScopeURLs), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				fmt.Fprintf(&b, "%s  \n", line)
			}
		}
	}
	if strings.TrimSpace(r.AuthNote) != "" {
		fmt.Fprintf(&b, "**HTTP Basic Auth:** %s  \n", strings.TrimSpace(r.AuthNote))
	}
	if strings.TrimSpace(r.Methodology) != "" {
		fmt.Fprintf(&b, "**Methodology:** %s  \n", strings.TrimSpace(r.Methodology))
	}
	b.WriteString("\n---\n\n")

	// 1. Summary
	b.WriteString("## 1. Summary\n\n")
	if strings.TrimSpace(r.PlanningText) != "" {
		b.WriteString("### Planning\n\n" + strings.TrimSpace(r.PlanningText) + "\n\n")
	}
	if strings.TrimSpace(r.ExecutionText) != "" {
		b.WriteString("### Execution\n\n" + strings.TrimSpace(r.ExecutionText) + "\n\n")
	}
	if strings.TrimSpace(r.ReportingText) != "" {
		b.WriteString("### Reporting\n\n" + strings.TrimSpace(r.ReportingText) + "\n\n")
	}
	b.WriteString("### Findings Summary\n\n")
	b.WriteString("| # | OWASP Category | Finding | Severity |\n")
	b.WriteString("|---|----------------|---------|----------|\n")
	for i, f := range in.Findings {
		fmt.Fprintf(&b, "| 3.%d | %s | %s | %s |\n", i+1, escapeMDCell(f.VulnClass), escapeMDCell(findingTitle(f)), escapeMDCell(titleSeverity(f.Severity)))
	}
	b.WriteString("\n---\n\n")

	// 2. Risk Handling Recommendations (static, verbatim from template)
	b.WriteString("## 2. Risk Handling Recommendations\n\n")
	b.WriteString("| Risk impact | Description |\n")
	b.WriteString("|-------------|-------------|\n")
	b.WriteString("| **Critical** | It is recommended to take immediate mitigating actions or limit the possibility of vulnerability exploitation. |\n")
	b.WriteString("| **High** | It is recommended to take mitigating actions as soon as possible. |\n")
	b.WriteString("| **Medium** | The mitigating actions should be taken after eliminating the vulnerabilities with critical and high risk impact. |\n")
	b.WriteString("| **Low** | The mitigating actions should be taken after eliminating the vulnerabilities with critical, high, and medium risk impact. |\n")
	b.WriteString("\nThe decision whether to take mitigating actions should be made by the client.\n\n---\n\n")

	// 3. Vulnerabilities
	b.WriteString("## 3. Vulnerabilities\n\n")
	for i, f := range in.Findings {
		if i > 0 {
			b.WriteString("---\n\n")
		}
		fmt.Fprintf(&b, "### 3.%d. %s\n\n", i+1, findingTitle(f))
		cvss := "—"
		if f.CvssScore != nil {
			cvss = fmt.Sprintf("%g", *f.CvssScore)
		}
		asvs := strings.TrimSpace(f.Asvs)
		if asvs == "" {
			asvs = "—"
		}
		fmt.Fprintf(&b, "| Risk impact | **%s** | CVSS | **%s** | ASVS | **%s** |\n", titleSeverity(f.Severity), cvss, escapeMDCell(asvs))
		b.WriteString("|---|---|---|---|---|---|\n")
		rows := []struct{ label, val string }{
			{"Exploitation conditions", f.ExploitationConditions},
			{"Exploitation results", f.ExploitationResults},
			{"References", f.Refs},
			{"Remediation", f.Remediation},
		}
		for _, row := range rows {
			if strings.TrimSpace(row.val) != "" {
				fmt.Fprintf(&b, "| **%s** | %s | | | | |\n", row.label, escapeMDCell(strings.TrimSpace(row.val)))
			}
		}
		b.WriteString("\n")
		if strings.TrimSpace(f.Summary) != "" {
			b.WriteString("**Vulnerability description:**\n\n" + strings.TrimSpace(f.Summary) + "\n\n")
		}
		testCase := strings.TrimSpace(f.Report)
		if testCase == "" {
			testCase = strings.TrimSpace(f.Evidence)
		}
		if testCase != "" {
			b.WriteString("**Test case:**\n\n" + testCase + "\n\n")
		}
	}
	if len(in.Findings) > 0 {
		b.WriteString("---\n\n")
	}

	// 4. Additional Notes
	if strings.TrimSpace(r.AdditionalNotes) != "" {
		b.WriteString("## 4. Additional Notes\n\n")
		for _, line := range strings.Split(strings.TrimSpace(r.AdditionalNotes), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if !strings.HasPrefix(line, "-") {
				line = "- " + line
			}
			b.WriteString(line + "\n")
		}
		b.WriteString("\n---\n\n")
	}

	// 5. Remediation Priority
	b.WriteString("## 5. Remediation Priority\n\n")
	b.WriteString("| Priority | Finding | Action |\n")
	b.WriteString("|----------|---------|--------|\n")
	for i, f := range in.Findings {
		priority := "Next sprint"
		switch strings.ToLower(strings.TrimSpace(f.Severity)) {
		case "critical":
			priority = "Immediate"
		case "high":
			priority = "This sprint"
		}
		actionLine := ""
		if strings.TrimSpace(f.Remediation) != "" {
			actionLine = strings.Split(strings.TrimSpace(f.Remediation), "\n")[0]
			actionLine = strings.TrimSpace(actionLine)
			if utf8.RuneCountInString(actionLine) > 120 {
				runes := []rune(actionLine)
				actionLine = string(runes[:120])
			}
		}
		if actionLine == "" {
			actionLine = findingTitle(f)
		}
		fmt.Fprintf(&b, "| %s | 3.%d. %s | %s |\n", priority, i+1, escapeMDCell(findingTitle(f)), escapeMDCell(actionLine))
	}
	b.WriteString("\n")
	return b.String()
}
