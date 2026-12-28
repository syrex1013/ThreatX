package report

import (
	"strings"
	"testing"
)

func TestCVSS31Score(t *testing.T) {
	cases := []struct {
		v     string
		score float64
		sev   string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "high"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"},
		{"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, "low"},
	}
	for _, c := range cases {
		score, sev, err := CVSS31Score(c.v)
		if err != nil {
			t.Fatalf("%s: %v", c.v, err)
		}
		if score != c.score || sev != c.sev {
			t.Errorf("%s -> %.1f %s, want %.1f %s", c.v, score, sev, c.score, c.sev)
		}
	}
	if _, _, err := CVSS31Score("nonsense"); err == nil {
		t.Fatal("expected invalid vector error")
	}
}

func TestFindDuplicates(t *testing.T) {
	q := FindingText{ID: "1", Title: "SQL injection in search", VulnClass: "SQL Injection", Summary: "Error based sqli in q parameter of www.acme.com/search", Asset: "https://www.acme.com/search"}
	cands := []FindingText{
		{ID: "2", Title: "SQL injection in site search API", VulnClass: "SQL Injection", Summary: "Error-based SQL injection in the q parameter allows reading schema", Asset: "https://www.acme.com/search"},
		{ID: "3", Title: "IDOR in invoice", VulnClass: "IDOR", Summary: "Invoice id can be enumerated", Asset: "https://billing.acme.com/invoice"},
		{ID: "4", Title: "Unrelated", VulnClass: "XSS", Summary: "Reflected XSS in profile", Asset: "https://other.test"},
	}
	matches := FindDuplicates(q, cands, 0.25)
	if len(matches) == 0 || matches[0].ID != "2" || matches[0].Score < 0.3 {
		t.Fatalf("matches = %+v", matches)
	}
	for _, m := range matches {
		if m.ID == "3" || m.ID == "4" {
			t.Errorf("false duplicate %+v", m)
		}
	}
}

func TestPlatformReportsAndRedaction(t *testing.T) {
	f := AssistantFinding{Title: "SQLi", Severity: "high", Asset: "https://x.test/search", Summary: "SQLi in q.", Steps: "1. curl https://x.test/search?q='", Impact: "Read data.", Evidence: "error", Remediation: "Use parameters.", CVSS: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", CVE: "CVE-2024-0001", KEV: true}
	for _, p := range []string{"hackerone", "bugcrowd", "immunefi", "generic"} {
		out, err := RenderPlatformReport(p, f)
		if err != nil || !strings.Contains(out, "SQLi") || !strings.Contains(out, "8.8") || !strings.Contains(out, "CVE-2024-0001") {
			t.Errorf("platform %s: err=%v out=%s", p, err, out)
		}
	}
	h, _ := RenderPlatformReport("hackerone", f)
	if !strings.Contains(h, "Steps To Reproduce") || !strings.Contains(h, "Impact") {
		t.Errorf("hackerone template wrong: %s", h)
	}
	raw := "email alice@example.com token Bearer abcdefghijklmnop password=hunter2 AKIAABCDEFGHIJKLMNOP url https://user:secret@host.test/x jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef"
	red := RedactSecrets(raw)
	for _, leak := range []string{"alice@example.com", "abcdefghijklmnop", "hunter2", "AKIAABCDEFGHIJKLMNOP", "user:secret@", "eyJhbGciOiJIUzI1NiJ9"} {
		if strings.Contains(red, leak) {
			t.Errorf("redaction leaked %q: %s", leak, red)
		}
	}
}

func TestScoreImpact(t *testing.T) {
	s, err := ScoreImpact("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 0.1, false)
	if err != nil || s.Priority != "P0" || s.Severity != "critical" {
		t.Fatalf("impact = %+v err=%v", s, err)
	}
	low, _ := ScoreImpact("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 0.01, false)
	if low.Priority != "P3" {
		t.Fatalf("low priority = %+v", low)
	}
}
