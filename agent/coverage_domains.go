package agent

import (
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// DomainMatch is one classified domain with the keyword evidence that matched.
type DomainMatch struct {
	Domain   string   `json:"domain"`
	Evidence []string `json:"evidence"`
}

// domainKeywords maps each of the nine coverage domains to the free-text
// markers that indicate it. Deterministic, no network; a text with no marker
// produces no match (never infer coverage from absence).
var domainKeywords = map[string][]string{
	"sqli":   {"sql injection", "sqli", "union select", "' or 1=1", "blind sql"},
	"xss":    {"cross-site scripting", "xss", "<script>", "javascript:"},
	"idor":   {"idor", "insecure direct object", "bola", "cross-tenant", "object reference"},
	"ssrf":   {"ssrf", "server-side request", "metadata endpoint", "169.254.169.254", "127.0.0.1"},
	"rce":    {"remote code execution", "rce", "command injection", "os command", "shell"},
	"lfi":    {"local file inclusion", "lfi", "path traversal", "../", "etc/passwd"},
	"xxe":    {"xml external entity", "xxe", "<!entity", "external entity"},
	"csrf":   {"cross-site request forgery", "csrf", "anti-csrf", "state-changing"},
	"upload": {"file upload", "unrestricted upload", "webshell", "multipart upload"},
}

// ClassifyCoverageText maps free text (a fact or finding summary) onto the nine
// domains. Matching is case-insensitive substring lookup; multiple domains can
// match one text.
func ClassifyCoverageText(text string) []DomainMatch {
	lower := strings.ToLower(text)
	var out []DomainMatch
	for _, dom := range db.DefaultCoverageDomains {
		var evidence []string
		for _, kw := range domainKeywords[dom] {
			if strings.Contains(lower, kw) {
				evidence = append(evidence, kw)
			}
		}
		if len(evidence) > 0 {
			out = append(out, DomainMatch{Domain: dom, Evidence: evidence})
		}
	}
	return out
}

// ExtractCoverageDomains returns just the matched domain names.
func ExtractCoverageDomains(text string) []string {
	ms := ClassifyCoverageText(text)
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Domain)
	}
	return out
}
