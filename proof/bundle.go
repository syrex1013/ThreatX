package proof

import (
	"sort"
	"strings"
	"time"
)

// BundleTrafficSnapshot is one redacted traffic capture exported in a POC bundle.
type BundleTrafficSnapshot struct {
	SnapshotID string `json:"snapshot_id,omitempty"`
	TrafficRef string `json:"traffic_ref,omitempty"`
	Role       string `json:"role,omitempty"`
	Note       string `json:"note,omitempty"`
	URL        string `json:"url,omitempty"`
	Method     string `json:"method,omitempty"`
	Status     int    `json:"status,omitempty"`
	ReqHead    string `json:"req_head,omitempty"`
	ReqBody    string `json:"req_body,omitempty"`
	RespHead   string `json:"resp_head,omitempty"`
	RespBody   string `json:"resp_body,omitempty"`
}

// ReplayStep is one request in the structured replay spec.
type ReplayStep struct {
	Role     string            `json:"role,omitempty"`
	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body,omitempty"`
	Expected string            `json:"expected,omitempty"`
}

// ReplaySpec is the machine-readable replay instructions exported as replay.json.
type ReplaySpec struct {
	FindingID  int64             `json:"finding_id"`
	Verifier   string            `json:"verifier,omitempty"`
	TrafficRef string            `json:"traffic_ref,omitempty"`
	Method     string            `json:"method,omitempty"`
	URL        string            `json:"url,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	Roles      []string          `json:"roles,omitempty"`
	Steps      []ReplayStep      `json:"steps,omitempty"`
}

// PocBundle is the JSON representation of a proof-carrying finding bundle.
type PocBundle struct {
	FindingID     int64                   `json:"finding_id"`
	Finding       map[string]any          `json:"finding"`
	CWE           string                  `json:"cwe"`
	CVSSVector    string                  `json:"cvss_vector"`
	CVSSScore     float64                 `json:"cvss_score"`
	Severity      string                  `json:"severity"`
	Traffic       []BundleTrafficSnapshot `json:"traffic"`
	VerifierTrace map[string]any          `json:"verifier_trace"`
	ReplaySpec    ReplaySpec              `json:"replay"`
	GeneratedAt   time.Time               `json:"generated_at"`
}

// CanonicalCWE maps vulnerability vocabulary to a canonical CWE id.
func CanonicalCWE(vulnClass, name, summary string) string {
	low := strings.ToLower(vulnClass + " " + name + " " + summary)
	switch {
	case strings.Contains(low, "sqli") || strings.Contains(low, "sql injection") || strings.Contains(low, "sql_injection"):
		return "CWE-89"
	case strings.Contains(low, "xss") || strings.Contains(low, "cross-site scripting"):
		return "CWE-79"
	case strings.Contains(low, "ssrf") || strings.Contains(low, "server-side request"):
		return "CWE-918"
	case strings.Contains(low, "idor") || strings.Contains(low, "bola") || strings.Contains(low, "insecure direct object"):
		return "CWE-639"
	case strings.Contains(low, "csrf") || strings.Contains(low, "cross-site request"):
		return "CWE-352"
	case strings.Contains(low, "open redirect") || strings.Contains(low, "open_redirect"):
		return "CWE-601"
	case strings.Contains(low, "command injection") || strings.Contains(low, "cmdi") || strings.Contains(low, "os command"):
		return "CWE-78"
	case strings.Contains(low, "rce") || strings.Contains(low, "remote code execution"):
		return "CWE-94"
	case strings.Contains(low, "path traversal") || strings.Contains(low, "directory traversal") || strings.Contains(low, "lfi"):
		return "CWE-22"
	case strings.Contains(low, "xxe") || strings.Contains(low, "xml external"):
		return "CWE-611"
	case strings.Contains(low, "deserial"):
		return "CWE-502"
	case strings.Contains(low, "ssti") || strings.Contains(low, "template injection"):
		return "CWE-1336"
	case strings.Contains(low, "jwt") || strings.Contains(low, "token signature"):
		return "CWE-347"
	case strings.Contains(low, "auth bypass") || strings.Contains(low, "missing auth") || strings.Contains(low, "authentication bypass"):
		return "CWE-306"
	case strings.Contains(low, "privilege") || strings.Contains(low, "priv esc") || strings.Contains(low, "mass assignment"):
		return "CWE-269"
	case strings.Contains(low, "race") || strings.Contains(low, "business logic"):
		return "CWE-362"
	case strings.Contains(low, "cqrs") || strings.Contains(low, "cors"):
		return "CWE-942"
	case strings.Contains(low, "graphql introspection") || strings.Contains(low, "info leak") || strings.Contains(low, "information disclosure") || strings.Contains(low, "exposure"):
		return "CWE-200"
	case strings.Contains(low, "file upload") || strings.Contains(low, "unrestricted upload"):
		return "CWE-434"
	}
	return "CWE-200"
}

// DefaultCVSSVector returns a canonical CVSS 3.1 base vector for a severity.
func DefaultCVSSVector(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	case "high":
		return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
	case "low":
		return "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	default:
		return "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N"
	}
}

// RedactReplayHeaders removes credential headers from a replay header map.
func RedactReplayHeaders(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		lk := strings.ToLower(k)
		if lk == "cookie" || lk == "authorization" || lk == "x-api-key" || lk == "proxy-authorization" {
			out[k] = "[redacted]"
			continue
		}
		out[k] = v
	}
	return out
}

// SortedHeaderKeys returns header keys in deterministic order.
func SortedHeaderKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
