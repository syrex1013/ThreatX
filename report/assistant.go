package report

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// CVSS31Score computes a CVSS v3.1 base score from a vector string.
func CVSS31Score(vector string) (float64, string, error) {
	v := strings.TrimSpace(vector)
	v = strings.TrimPrefix(v, "CVSS:3.1/")
	v = strings.TrimPrefix(v, "CVSS:3.0/")
	if v == "" || v == vector && strings.Contains(vector, ":") && !strings.HasPrefix(strings.ToUpper(vector), "AV:") {
		return 0, "", errors.New("report: unsupported CVSS vector (only CVSS 3.0/3.1 base vectors are supported)")
	}
	m := map[string]string{}
	for _, part := range strings.Split(v, "/") {
		k, val, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		m[strings.ToUpper(strings.TrimSpace(k))] = strings.ToUpper(strings.TrimSpace(val))
	}
	av, ok1 := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac, ok2 := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui, ok3 := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	if !ok1 || !ok2 || !ok3 {
		return 0, "", errors.New("report: CVSS vector missing required AV/AC/UI metrics")
	}
	scopeChanged := m["S"] == "C"
	scopeUnchanged := m["S"] == "U"
	if !scopeChanged && !scopeUnchanged {
		return 0, "", errors.New("report: CVSS vector missing S metric")
	}
	pr, ok := func() (float64, bool) {
		if scopeChanged {
			x, ok := map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}[m["PR"]]
			return x, ok
		}
		x, ok := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
		return x, ok
	}()
	if !ok {
		return 0, "", errors.New("report: CVSS vector missing/invalid PR metric")
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, cok := cia[m["C"]]
	i, iok := cia[m["I"]]
	a, aok := cia[m["A"]]
	if !cok || !iok || !aok {
		return 0, "", errors.New("report: CVSS vector missing/invalid C/I/A metrics")
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	expl := 8.22 * av * ac * pr * ui
	var score float64
	if impact <= 0 {
		score = 0
	} else if scopeUnchanged {
		score = roundUp(minFloat(impact+expl, 10))
	} else {
		score = roundUp(minFloat(1.08*(impact+expl), 10))
	}
	return score, CVSSSeverity(score), nil
}

func CVSSSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	}
	return "none"
}

func pow(x, y float64) float64 {
	// Small dependency-free integer exponent helper for CVSS's 15th power.
	r := 1.0
	for i := 0; i < int(y); i++ {
		r *= x
	}
	return r
}

func roundUp(x float64) float64 {
	// CVSS 3.1 roundup: smallest number, to one decimal place, >= x.
	i := int(x * 100000)
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return float64((i/10000)+1) / 10
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// FindingText is the normalized text compared for duplicates.
type FindingText struct {
	ID        string `json:"id"`
	Title     string `json:"title,omitempty"`
	VulnClass string `json:"vuln_class,omitempty"`
	Summary   string `json:"summary,omitempty"`
	Asset     string `json:"asset,omitempty"`
	CVE       string `json:"cve,omitempty"`
}

// DuplicateMatch is one candidate duplicate with similarity score.
type DuplicateMatch struct {
	ID           string   `json:"id"`
	Score        float64  `json:"score"`
	SharedTokens []string `json:"shared_tokens,omitempty"`
	Reason       string   `json:"reason"`
}

func findingTokens(f FindingText) map[string]bool {
	out := map[string]bool{}
	text := strings.ToLower(strings.Join([]string{f.Title, f.VulnClass, f.Summary, f.Asset}, " "))
	var cur strings.Builder
	flush := func() {
		tok := cur.String()
		cur.Reset()
		if len(tok) < 3 || stopTokens[tok] {
			return
		}
		out[tok] = true
	}
	for _, r := range text {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

var stopTokens = map[string]bool{"the": true, "and": true, "for": true, "with": true, "from": true, "that": true, "this": true, "via": true, "into": true, "are": true, "on": true, "to": true, "of": true, "an": true, "is": true, "in": true}

// FindDuplicates ranks candidate findings by token Jaccard similarity; CVE
// equality or matching class+asset boosts the score.
func FindDuplicates(query FindingText, candidates []FindingText, threshold float64) []DuplicateMatch {
	if threshold <= 0 {
		threshold = 0.3
	}
	qTok := findingTokens(query)
	var out []DuplicateMatch
	for _, c := range candidates {
		if c.ID != "" && c.ID == query.ID {
			continue
		}
		cTok := findingTokens(c)
		inter := 0
		var shared []string
		for t := range qTok {
			if cTok[t] {
				inter++
				shared = append(shared, t)
			}
		}
		union := len(qTok) + len(cTok) - inter
		score := 0.0
		if union > 0 {
			score = float64(inter) / float64(union)
		}
		reasons := []string{}
		if query.CVE != "" && strings.EqualFold(query.CVE, c.CVE) {
			score = maxFloat(score, 0.95)
			reasons = append(reasons, "same CVE")
		}
		if normalizedClass(query.VulnClass) != "" && normalizedClass(query.VulnClass) == normalizedClass(c.VulnClass) {
			sameAsset := query.Asset != "" && strings.EqualFold(strings.TrimSpace(query.Asset), strings.TrimSpace(c.Asset))
			if sameAsset {
				score += 0.15
				reasons = append(reasons, "same class and asset")
			} else {
				score += 0.05
				reasons = append(reasons, "same vulnerability class")
			}
		}
		if score > 1 {
			score = 1
		}
		if score < threshold {
			continue
		}
		sort.Strings(shared)
		if len(shared) > 8 {
			shared = shared[:8]
		}
		if len(reasons) == 0 {
			reasons = append(reasons, fmt.Sprintf("%d shared content tokens", inter))
		}
		out = append(out, DuplicateMatch{ID: c.ID, Score: round2(score), SharedTokens: shared, Reason: strings.Join(reasons, "; ")})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score == out[j].Score {
			return out[i].ID < out[j].ID
		}
		return out[i].Score > out[j].Score
	})
	return out
}

func normalizedClass(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}
func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }
func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

// ImpactScore combines CVSS, EPSS and KEV into a prioritized score.
type ImpactScore struct {
	CVSS      float64 `json:"cvss"`
	Severity  string  `json:"severity"`
	EPSS      float64 `json:"epss"`
	KEV       bool    `json:"kev"`
	Priority  string  `json:"priority"`
	Score     float64 `json:"score"`
	Rationale string  `json:"rationale"`
}

func ScoreImpact(cvssVector string, epss float64, kev bool) (ImpactScore, error) {
	score, sev, err := CVSS31Score(cvssVector)
	if err != nil {
		return ImpactScore{}, err
	}
	if epss < 0 {
		epss = 0
	}
	if epss > 1 {
		epss = 1
	}
	combined := score*0.75 + epss*10*0.25
	if kev {
		combined += 1.5
		if combined > 10 {
			combined = 10
		}
	}
	priority := "P3"
	var why []string
	why = append(why, fmt.Sprintf("CVSS %.1f (%s)", score, sev))
	if epss > 0 {
		why = append(why, fmt.Sprintf("EPSS %.1f%%", epss*100))
	}
	if kev {
		why = append(why, "CISA KEV listed")
	}
	switch {
	case kev || score >= 9 || combined >= 8.5:
		priority = "P0"
	case score >= 7 || combined >= 6.5:
		priority = "P1"
	case score >= 4 || combined >= 4:
		priority = "P2"
	}
	return ImpactScore{CVSS: score, Severity: sev, EPSS: epss, KEV: kev, Priority: priority, Score: round2(combined), Rationale: strings.Join(why, "; ") + " → " + priority}, nil
}

// AssistantFinding is the input for report template rendering.
type AssistantFinding struct {
	ID          string   `json:"id,omitempty"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity,omitempty"`
	Asset       string   `json:"asset,omitempty"`
	Summary     string   `json:"summary,omitempty"`
	Steps       string   `json:"steps,omitempty"`
	Impact      string   `json:"impact,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	CVSS        string   `json:"cvss,omitempty"`
	CVSSScore   float64  `json:"cvss_score,omitempty"`
	CVE         string   `json:"cve,omitempty"`
	EPSS        float64  `json:"epss,omitempty"`
	KEV         bool     `json:"kev,omitempty"`
	References  []string `json:"references,omitempty"`
}

// RenderPlatformReport renders a submission template for hackerone, bugcrowd,
// immunefi, or generic.
func RenderPlatformReport(platform string, f AssistantFinding) (string, error) {
	p := strings.ToLower(strings.TrimSpace(platform))
	if p == "" {
		p = "generic"
	}
	if f.Title == "" {
		f.Title = "Untitled finding"
	}
	if f.Severity == "" {
		f.Severity = "medium"
	}
	scoring := ""
	if f.CVSS != "" {
		if s, sev, err := CVSS31Score(f.CVSS); err == nil {
			scoring = fmt.Sprintf("CVSS: %.1f (%s) `%s`", s, sev, f.CVSS)
			if f.CVSSScore == 0 {
				f.CVSSScore = s
			}
		} else {
			return "", err
		}
	} else if f.CVSSScore > 0 {
		scoring = fmt.Sprintf("CVSS: %.1f (%s)", f.CVSSScore, CVSSSeverity(f.CVSSScore))
	}
	if f.CVE != "" {
		if scoring != "" {
			scoring += " · "
		}
		scoring += f.CVE
		if f.KEV {
			scoring += " (KEV)"
		}
	}
	if f.EPSS > 0 {
		if scoring != "" {
			scoring += " · "
		}
		scoring += fmt.Sprintf("EPSS %.1f%%", f.EPSS*100)
	}
	var b strings.Builder
	switch p {
	case "hackerone":
		fmt.Fprintf(&b, "# %s\n\n", f.Title)
		fmt.Fprintf(&b, "## Summary\n\n%s\n\n", strings.TrimSpace(f.Summary))
		fmt.Fprintf(&b, "## Steps To Reproduce\n\n%s\n\n", strings.TrimSpace(f.Steps))
		fmt.Fprintf(&b, "## Impact\n\n%s\n\n", strings.TrimSpace(f.Impact))
		fmt.Fprintf(&b, "## Supporting Material/References\n\n%s\n\n", strings.TrimSpace(f.Evidence))
		if scoring != "" {
			fmt.Fprintf(&b, "## Severity\n\n- %s\n- Severity: %s\n\n", scoring, f.Severity)
		}
	case "bugcrowd":
		fmt.Fprintf(&b, "# %s\n\n", f.Title)
		fmt.Fprintf(&b, "## Vulnerability Description\n\n%s\n\n", strings.TrimSpace(f.Summary))
		fmt.Fprintf(&b, "## Steps to Reproduce\n\n%s\n\n", strings.TrimSpace(f.Steps))
		fmt.Fprintf(&b, "## Expected Result\n\nExpected behavior as documented; the vulnerable behavior below was observed.\n\n## Actual Result\n\n%s\n\n", strings.TrimSpace(f.Evidence))
		fmt.Fprintf(&b, "## Environment\n\n- Asset: %s\n- Severity: %s\n", f.Asset, f.Severity)
		if scoring != "" {
			fmt.Fprintf(&b, "- Scoring: %s\n", scoring)
		}
		b.WriteString("\n")
		if f.Remediation != "" {
			fmt.Fprintf(&b, "## Suggested Fix\n\n%s\n\n", strings.TrimSpace(f.Remediation))
		}
	case "immunefi":
		fmt.Fprintf(&b, "# %s\n\n", f.Title)
		fmt.Fprintf(&b, "## Severity\n\n%s\n\n", strings.ToUpper(f.Severity))
		if scoring != "" {
			fmt.Fprintf(&b, "- %s\n\n", scoring)
		}
		fmt.Fprintf(&b, "## Assets\n\n%s\n\n", f.Asset)
		fmt.Fprintf(&b, "## Summary\n\n%s\n\n", strings.TrimSpace(f.Summary))
		fmt.Fprintf(&b, "## Impact\n\n%s\n\n", strings.TrimSpace(f.Impact))
		fmt.Fprintf(&b, "## Proof of Concept\n\n%s\n\n", strings.TrimSpace(f.Evidence))
		fmt.Fprintf(&b, "## Recommendation\n\n%s\n\n", strings.TrimSpace(f.Remediation))
	default:
		fmt.Fprintf(&b, "# %s\n\n- Severity: %s\n- Asset: %s\n", f.Title, f.Severity, f.Asset)
		if scoring != "" {
			fmt.Fprintf(&b, "- Scoring: %s\n", scoring)
		}
		fmt.Fprintf(&b, "\n## Summary\n\n%s\n\n## Steps\n\n%s\n\n## Impact\n\n%s\n\n## Evidence\n\n%s\n\n## Remediation\n\n%s\n",
			strings.TrimSpace(f.Summary), strings.TrimSpace(f.Steps), strings.TrimSpace(f.Impact), strings.TrimSpace(f.Evidence), strings.TrimSpace(f.Remediation))
	}
	if len(f.References) > 0 {
		b.WriteString("## References\n\n")
		for _, r := range f.References {
			fmt.Fprintf(&b, "- %s\n", strings.TrimSpace(r))
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String()) + "\n", nil
}

var redactPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*\b`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|api[_-]?key|token|authorization)\s*[:=]\s*["']?)[^"'\s&,;]{4,}`),
	regexp.MustCompile(`(?i)(https?://[^/\s:@]+:)[^@\s/]+(@)`),
	regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`),
}

// RedactSecrets masks common credentials, tokens, emails and long hashes in
// report text before external submission.
func RedactSecrets(s string) string {
	out := s
	for i, re := range redactPatterns {
		switch i {
		case 0:
			out = re.ReplaceAllString(out, "[redacted-email]")
		case 1:
			out = re.ReplaceAllString(out, "[redacted-jwt]")
		case 2:
			out = re.ReplaceAllString(out, "[redacted-aws-key]")
		case 3:
			out = re.ReplaceAllString(out, "${1}[redacted-token]")
		case 4:
			out = re.ReplaceAllString(out, "${1}[redacted-secret]")
		case 5:
			out = re.ReplaceAllString(out, "${1}[redacted-password]${2}")
		default:
			out = re.ReplaceAllString(out, "[redacted-hex]")
		}
	}
	return out
}
