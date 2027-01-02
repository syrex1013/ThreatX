// Package chains synthesizes executable exploit chains from confirmed findings
// and verifies each generated next-step probe with captured HTTP evidence.
package chains

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/syrex1013/ThreatX/knowledge"
	"github.com/syrex1013/ThreatX/proof"
)

// Finding is the minimal finding view needed to synthesize a chain.
type Finding struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	VulnClass string `json:"vuln_class"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	AssetURL  string `json:"asset_url"`
	Status    string `json:"status"`
	Verified  bool   `json:"verified,omitempty"`
}

// Probe is a concrete, scope-gated HTTP verification request for one step.
type Probe struct {
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         string            `json:"body,omitempty"`
	ExpectStatus []int             `json:"expect_status,omitempty"`
	BodyContains []string          `json:"body_contains,omitempty"`
	BodyRegex    string            `json:"body_regex,omitempty"`
	// Baseline is the benign control request for a differential check: the same
	// endpoint without the mutation. When set and the probe matches, the control
	// must NOT match the same oracle — otherwise the signal is an app error page
	// (false-positive guard) and the step stays unverified.
	Baseline *Probe `json:"baseline,omitempty"`
	// FpGuards carries the class false-positive guards (knowledge pack) the
	// verification must record: a match still proves the class only when the
	// guard's differential condition holds.
	FpGuards []string `json:"fp_guards,omitempty"`
	// Payloads are alternative class payloads to retry when the primary URL
	// does not match the oracle (curated menu from the knowledge pack).
	Payloads []string `json:"payloads,omitempty"`
}

// Step is one edge/action in a chain.
type Step struct {
	Index     int    `json:"index"`
	Action    string `json:"action"`
	FindingID string `json:"finding_id,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Probe     *Probe `json:"probe,omitempty"`
	Verified  bool   `json:"verified"`
	Status    string `json:"status"`
	Evidence  string `json:"evidence,omitempty"`
}

// Chain is an ordered exploit path with verification state per step.
type Chain struct {
	ID         string   `json:"id"`
	RunID      int64    `json:"run_id,omitempty"`
	Name       string   `json:"name"`
	Severity   string   `json:"severity"`
	Summary    string   `json:"summary"`
	FindingIDs []string `json:"finding_ids"`
	Steps      []Step   `json:"steps"`
	Complete   bool     `json:"complete"`
	Confidence int      `json:"confidence"`
}

type class string

const (
	cSQLi  class = "sqli"
	cIDOR  class = "idor"
	cAuth  class = "auth"
	cCreds class = "credentials"
	cSSRF  class = "ssrf"
	cExec  class = "exec"
	cXSS   class = "xss"
	cToken class = "token"
)

func classify(f Finding) class {
	s := strings.ToLower(strings.Join([]string{f.Name, f.VulnClass, f.Summary}, " "))
	switch {
	case containsAny(s, "sql injection", "sqli", "sql-injection"):
		return cSQLi
	case containsAny(s, "server-side request forgery", "ssrf"):
		return cSSRF
	case containsAny(s, "remote code execution", "command injection", "file upload", "unrestricted upload", "upload", "deserialization", "ssti", "rce"):
		return cExec
	case containsAny(s, "idor", "insecure direct object", "object reference", "broken object level"):
		return cIDOR
	case containsAny(s, "xss", "cross-site scripting"):
		return cXSS
	case containsAny(s, "jwt", "oauth", "oidc", "saml", "session token", "token forge", "token"):
		return cToken
	case containsAny(s, "credential", "api key", "secret", "password", "leak", "exposure"):
		return cCreds
	case containsAny(s, "auth bypass", "authentication bypass", "login bypass", "default password", "weak password", "access control", "privilege", "admin"):
		return cAuth
	}
	return ""
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func maxSeverity(findings []Finding) string {
	best := ""
	for _, f := range findings {
		if severityRank(f.Severity) > severityRank(best) {
			best = strings.ToLower(strings.TrimSpace(f.Severity))
		}
	}
	if best == "" {
		best = "medium"
	}
	return best
}

func sortedFindings(in []Finding) []Finding {
	out := append([]Finding(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		if severityRank(out[i].Severity) != severityRank(out[j].Severity) {
			return severityRank(out[i].Severity) > severityRank(out[j].Severity)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

var methodURLRe = regexp.MustCompile(`(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://[^\s"'<>]+)`)
var urlRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

func requestFromFinding(f Finding) (method, rawURL string) {
	for _, s := range []string{f.Evidence, f.Summary, f.AssetURL} {
		if m := methodURLRe.FindStringSubmatch(s); len(m) == 3 {
			return strings.ToUpper(m[1]), strings.TrimRight(m[2], ".,;)")
		}
	}
	for _, s := range []string{f.AssetURL, f.Evidence, f.Summary} {
		if u := urlRe.FindString(s); u != "" {
			return http.MethodGet, strings.TrimRight(u, ".,;)")
		}
	}
	return "", ""
}

// mutatedURL produces a concrete next-step probe URL for a class, preserving
// the observed request shape where possible.
func mutatedURL(rawURL string, kind string) string {
	if rawURL == "" {
		return ""
	}
	base, frag, hasFrag := strings.Cut(rawURL, "#")
	urlPart, query, hasQuery := strings.Cut(base, "?")
	if kind == "idor" {
		segs := strings.Split(urlPart, "/")
		for i := len(segs) - 1; i > 0; i-- {
			if allDigits(segs[i]) {
				n := 0
				for _, c := range segs[i] {
					n = n*10 + int(c-'0')
				}
				segs[i] = fmt.Sprintf("%d", n+1)
				urlPart = strings.Join(segs, "/")
				goto done
			}
		}
	done:
	} else if !hasQuery {
		switch kind {
		case "sqli":
			query = "id=1%27"
		case "xss":
			query = "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
		case "ssrf":
			query = "url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F"
		case "auth":
			query = "admin=true"
		}
		hasQuery = query != ""
	} else {
		parts := strings.Split(query, "&")
		mutated := false
		for i, p := range parts {
			k, v, ok := strings.Cut(p, "=")
			if !ok || v == "" {
				continue
			}
			switch kind {
			case "sqli":
				parts[i] = k + "=" + strings.ReplaceAll(strings.ReplaceAll(v, "%27", "'"), "'", "") + "%27"
				mutated = true
			case "xss":
				parts[i] = k + "=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
				mutated = true
			case "ssrf":
				parts[i] = k + "=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F"
				mutated = true
			case "idor":
				if allDigits(v) {
					n := 0
					for _, c := range v {
						n = n*10 + int(c-'0')
					}
					parts[i] = k + "=" + fmt.Sprintf("%d", n+1)
					mutated = true
				}
			}
			if mutated {
				break
			}
		}
		if !mutated && kind == "sqli" {
			parts = append(parts, "probe=1%27")
		}
		query = strings.Join(parts, "&")
	}
	out := urlPart
	if hasQuery {
		out += "?" + query
	}
	if hasFrag {
		out += "#" + frag
	}
	return out
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func probeFor(kind, rawURL string, method string) *Probe {
	if rawURL == "" {
		return nil
	}
	if method == "" {
		method = http.MethodGet
	}
	u := mutatedURL(rawURL, kind)
	p := &Probe{Method: method, URL: u}
	if pack, err := knowledge.Default(); err == nil && pack != nil {
		// Curated payload menu for the class: the primary payload replaces the
		// hard-coded default; the remaining variants are kept as ordered
		// alternatives the verifier retries.
		if menu := pack.PayloadMenu(kind); len(menu) > 0 && kind != "idor" {
			p.URL = payloadURL(rawURL, kind, menu[0])
			if len(menu) > 1 {
				p.Payloads = append([]string(nil), menu[1:]...)
			}
		}
		// Class false-positive guards from the technique overlay are attached so
		// the verification result records which guards the evidence satisfies.
		if entryKind := classKnowledgeID(kind); entryKind[0] != "" {
			if e, ok := pack.Lookup(entryKind[0], entryKind[1]); ok {
				p.FpGuards = append([]string(nil), e.FpGuards...)
			}
		}
	}
	switch kind {
	case "sqli":
		p.ExpectStatus = []int{200, 500}
		p.BodyRegex = `(?i)(sql syntax|sqlstate|syntax error|ora-[0-9]{5}|mysql_|postgresql|sqlite error|unclosed quotation)`
		p.Baseline = &Probe{Method: method, URL: baselineURL(rawURL)}
	case "xss":
		p.ExpectStatus = []int{200}
		p.BodyContains = []string{"<script>alert(1)</script>"}
	case "idor":
		p.ExpectStatus = []int{200}
		p.Baseline = &Probe{Method: method, URL: baselineURL(rawURL)}
	case "ssrf":
		p.ExpectStatus = []int{200, 301, 302, 403}
		p.BodyRegex = `(?i)(ami-id|instance-id|metadata|accesskeyid|security-credentials|computeMetadata)`
		p.Baseline = &Probe{Method: method, URL: baselineURL(rawURL)}
	case "auth":
		p.ExpectStatus = []int{200, 302}
	}
	return p
}

// baselineURL strips the probe mutation from a URL so a differential control
// request can be compared against the probe (the same endpoint with benign
// input). When the URL has no mutation the baseline simply repeats it.
// classKnowledgeID maps a chain class kind onto a knowledge-pack source+id whose
// technique overlay supplies the class vectors and false-positive guards.
func classKnowledgeID(kind string) [2]string {
	switch kind {
	case "sqli":
		return [2]string{"cwe", "CWE-89"}
	case "xss":
		return [2]string{"cwe", "CWE-79"}
	case "ssrf":
		return [2]string{"cwe", "CWE-918"}
	case "idor":
		return [2]string{"cwe", "CWE-639"}
	case "auth":
		return [2]string{"cwe", "CWE-287"}
	case "exec":
		return [2]string{"cwe", "CWE-94"}
	}
	return [2]string{}
}

// payloadURL rewrites the probe URL using one concrete class payload (query
// parameter insertion keeps the observed request shape).
func payloadURL(rawURL, kind, payload string) string {
	if rawURL == "" || payload == "" {
		return rawURL
	}
	base, frag, hasFrag := strings.Cut(rawURL, "#")
	urlPart, query, hasQuery := strings.Cut(base, "?")
	if kind == "idor" {
		return rawURL // the numeric id mutation is the payload for idor
	}
	esc := url.QueryEscape(payload)
	if !hasQuery {
		query = "q=" + esc
		hasQuery = true
	} else {
		parts := strings.Split(query, "&")
		mutated := false
		for i, p := range parts {
			k, v, ok := strings.Cut(p, "=")
			if !ok || v == "" {
				continue
			}
			parts[i] = k + "=" + esc
			mutated = true
			break
		}
		if !mutated {
			parts = append(parts, "probe="+esc)
		}
		query = strings.Join(parts, "&")
	}
	out := urlPart
	if hasQuery {
		out += "?" + query
	}
	if hasFrag {
		out += "#" + frag
	}
	return out
}

func baselineURL(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	base, frag, hasFrag := strings.Cut(rawURL, "#")
	urlPart, query, hasQuery := strings.Cut(base, "?")
	if hasQuery {
		parts := strings.Split(query, "&")
		out := parts[:0]
		for _, p := range parts {
			k, v, ok := strings.Cut(p, "=")
			if !ok || v == "" {
				continue
			}
			if proxied, _, ok := strings.Cut(v, ":"); ok && proxied != "" {
				_ = proxied
			}
			out = append(out, k+"=1")
		}
		query = strings.Join(out, "&")
	}
	res := urlPart
	if hasQuery && query != "" {
		res += "?" + query
	}
	if hasFrag {
		res += "#" + frag
	}
	return res
}

type template struct {
	id, name, summary string
	need, then        []class
	steps             []stepTemplate
}

type stepTemplate struct {
	action string
	class  class
	probe  bool // generate a concrete next-step probe
}

var templates = []template{
	{
		id: "sqli-creds-auth", name: "SQL injection → credential exfiltration → authenticated access",
		summary: "Use confirmed SQL injection to extract credentials, then validate them against login surfaces.",
		need:    []class{cSQLi}, then: []class{cCreds, cAuth},
		steps: []stepTemplate{
			{"Confirm SQL injection and enumerate DB metadata", cSQLi, false},
			{"Extract credential material (users, hashes, tokens) via SQLi", cSQLi, true},
			{"Reuse extracted credentials against login / admin portals", cAuth, true},
		},
	},
	{
		id: "idor-exfil", name: "IDOR → object enumeration → bulk data exfiltration",
		summary: "Enumerate adjacent object identifiers and verify unauthorized data access.",
		need:    []class{cIDOR}, then: nil,
		steps: []stepTemplate{
			{"Confirm unauthorized object access", cIDOR, false},
			{"Enumerate neighboring identifiers and expand access", cIDOR, true},
		},
	},
	{
		id: "ssrf-cloud", name: "SSRF → cloud metadata credential theft → cloud / lateral movement",
		summary: "Pivot server-side request forgery into cloud identity and control-plane enumeration.",
		need:    []class{cSSRF}, then: []class{cCreds, cToken, cAuth},
		steps: []stepTemplate{
			{"Confirm SSRF reachability and response reflection", cSSRF, false},
			{"Fetch cloud metadata credentials through the SSRF sink", cSSRF, true},
			{"Use harvested identity against cloud APIs / internal services", cCreds, true},
		},
	},
	{
		id: "upload-rce-lateral", name: "File upload / RCE → shell → lateral movement",
		summary: "Turn code execution into a foothold and move toward internal services.",
		need:    []class{cExec}, then: []class{cCreds, cAuth},
		steps: []stepTemplate{
			{"Confirm code execution or controllable file write", cExec, false},
			{"Execute a bounded proof command and record output", cExec, true},
			{"Harvest local secrets and pivot to internal access", cCreds, true},
		},
	},
	{
		id: "xss-ato", name: "XSS → session hijack → account takeover",
		summary: "Prove script execution and move to session/token capture and account takeover.",
		need:    []class{cXSS}, then: []class{cToken, cAuth},
		steps: []stepTemplate{
			{"Confirm script execution context", cXSS, true},
			{"Check session cookie attributes and theft impact", cToken, false},
			{"Validate takeover with a second session", cAuth, false},
		},
	},
	{
		id: "auth-token-admin", name: "Auth/token weakness → token forgery → admin takeover",
		summary: "Exploit an authentication or token flaw to obtain elevated privileges.",
		need:    []class{cAuth, cToken}, then: nil,
		steps: []stepTemplate{
			{"Confirm authentication/token weakness", cAuth, false},
			{"Forge or replay a privileged session", cToken, true},
			{"Access admin functionality and record proof", cAuth, false},
		},
	},
	{
		id: "creds-admin", name: "Exposed credentials → authenticated access → privilege escalation",
		summary: "Validate leaked credentials and test for administrative privilege.",
		need:    []class{cCreds}, then: []class{cAuth},
		steps: []stepTemplate{
			{"Validate leaked credentials", cCreds, false},
			{"Access authenticated surface", cAuth, true},
			{"Test privilege escalation / admin action", cAuth, false},
		},
	},
}

// Synthesize builds exploit-chain plans from findings. Findings that match a
// chain seed start the chain; matching companion findings attach to the chain.
// Missing capabilities remain as explicit generated probe steps.
func Synthesize(findings []Finding) []Chain {
	fs := sortedFindings(findings)
	byClass := map[class][]Finding{}
	for _, f := range fs {
		if c := classify(f); c != "" {
			byClass[c] = append(byClass[c], f)
		}
	}
	seen := map[string]bool{}
	var out []Chain
	for _, tpl := range templates {
		var seeds []Finding
		for _, c := range tpl.need {
			seeds = append(seeds, byClass[c]...)
		}
		if len(seeds) == 0 {
			continue
		}
		seeds = sortedFindings(seeds)
		// one chain per distinct primary finding for chains whose second class is optional
		for _, primary := range seeds {
			if seen[primary.ID+"|"+tpl.id] {
				continue
			}
			seen[primary.ID+"|"+tpl.id] = true
			chain := Chain{Name: tpl.name, Summary: tpl.summary, Severity: maxSeverity(seeds)}
			chain.FindingIDs = appendUnique(chain.FindingIDs, primary.ID)
			for _, c := range tpl.then {
				if len(byClass[c]) > 0 {
					for _, f := range byClass[c] {
						chain.FindingIDs = appendUnique(chain.FindingIDs, f.ID)
					}
				}
			}
			// Build steps; attach matching findings where available.
			used := map[string]bool{}
			for i, st := range tpl.steps {
				step := Step{Index: i + 1, Action: st.action, Status: "unverified"}
				if i == 0 && st.class == classify(primary) {
					step.FindingID = primary.ID
					step.Reason = findingReason(primary)
					if primary.Status == "confirmed" || primary.Status == "verified" || primary.Verified || strings.TrimSpace(primary.Evidence) != "" {
						step.Verified, step.Status = true, "verified"
						step.Evidence = firstNonEmpty(primary.Evidence, "confirmed finding: "+primary.Name)
					} else {
						step.Status = "pending"
					}
				} else {
					var match *Finding
					for _, cand := range byClass[st.class] {
						if !used[cand.ID] && cand.ID != primary.ID {
							cp := cand
							match = &cp
							break
						}
					}
					if match != nil {
						used[match.ID] = true
						step.FindingID = match.ID
						step.Reason = findingReason(*match)
						if match.Status == "confirmed" || match.Status == "verified" || match.Verified || strings.TrimSpace(match.Evidence) != "" {
							step.Verified, step.Status = true, "verified"
							step.Evidence = firstNonEmpty(match.Evidence, "confirmed finding: "+match.Name)
						}
					}
				}
				if step.FindingID == "" || step.Probe == nil {
					// Generate a next-step probe from the primary finding's observed request.
					method, rawURL := requestFromFinding(primary)
					if rawURL == "" {
						for _, f := range fs {
							if f.AssetURL != "" {
								rawURL = f.AssetURL
								method = http.MethodGet
								break
							}
						}
					}
					if st.probe || st.class == cSQLi || st.class == cXSS || st.class == cSSRF || st.class == cIDOR || st.class == cAuth {
						step.Probe = probeFor(string(st.class), rawURL, method)
					}
				}
				chain.Steps = append(chain.Steps, step)
			}
			chain.ID = chainID(tpl.id, primary.ID)
			chain.Confidence = confidence(chain)
			chain.Complete = chain.Confidence == 100
			out = append(out, chain)
		}
	}
	return out
}

func findingReason(f Finding) string {
	return strings.TrimSpace(strings.Join(nonEmpty(f.Name, f.Summary), " — "))
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func nonEmpty(vs ...string) []string {
	var out []string
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

func appendUnique(in []string, v string) []string {
	if v == "" {
		return in
	}
	for _, x := range in {
		if x == v {
			return in
		}
	}
	return append(in, v)
}

func chainID(tplID, findingID string) string {
	h := sha256.Sum256([]byte(tplID + "|" + findingID))
	return "chain-" + hex.EncodeToString(h[:6])
}

func confidence(c Chain) int {
	if len(c.Steps) == 0 {
		return 0
	}
	ok := 0
	for _, s := range c.Steps {
		if s.Verified {
			ok++
		}
	}
	return ok * 100 / len(c.Steps)
}

// Verify executes generated probes through client and updates step/chain state.
// Finding-only steps without probes keep their evidence-based verdict.
func Verify(ctx context.Context, client *http.Client, c Chain) (Chain, error) {
	if client == nil {
		client = http.DefaultClient
	}
	for i := range c.Steps {
		st := &c.Steps[i]
		if st.Probe == nil {
			if st.Verified {
				st.Status = "verified"
			} else if st.Status == "" || st.Status == "unverified" {
				st.Status = "needs_probe"
			}
			continue
		}
		verified, evidence := verifyProbe(ctx, client, st.Probe)
		st.Verified = verified
		st.Evidence = evidence
		if verified {
			st.Status = "verified"
		} else {
			st.Status = "unverified"
		}
	}
	c.Confidence = confidence(c)
	c.Complete = c.Confidence == 100
	return c, nil
}

// verifyProbe runs the primary probe, retries the class's alternative payloads
// when it does not match, and enforces the false-positive differential guard:
// a match that also matches the benign baseline control is not a finding (the
// app's error page, not the vulnerability).
func verifyProbe(ctx context.Context, client *http.Client, p *Probe) (bool, string) {
	ok, evidence := runProbe(ctx, client, p)
	if !ok {
		// Retry the class payload variants with the same oracle and baseline.
		for _, payload := range p.Payloads {
			retry := *p
			retry.Payloads = nil
			// Put the variant into the same query parameter the primary used.
			retry.URL = replaceProbePayload(p.URL, payload)
			if fok, fev := runProbe(ctx, client, &retry); fok {
				ok, evidence = true, fev+" (payload variant)"
				break
			}
		}
	}
	if ok && p.Baseline != nil && strings.TrimSpace(p.Baseline.URL) != "" && p.Baseline.URL != p.URL {
		// Control request: same endpoint, benign value, SAME oracle. If the
		// control also matches, the signal is an app-level error page (fp guard).
		control := *p
		control.URL = p.Baseline.URL
		control.Baseline = nil
		control.Payloads = nil
		bok, _ := runProbe(ctx, client, &control)
		if err := proof.Differential(ok, bok); err != nil {
			if errors.Is(err, proof.ErrControlMatch) {
				return false, err.Error() + " (" + evidence + ")"
			}
			return false, err.Error()
		}
	} else if ok {
		if err := proof.Differential(ok, false); err != nil {
			return false, err.Error()
		}
	}
	if ok && len(p.FpGuards) > 0 {
		evidence += " · fp_guards: " + strings.Join(clipGuards(p.FpGuards, 3), " | ")
	}
	return ok, evidence
}

func clipGuards(guards []string, n int) []string {
	if len(guards) <= n {
		return guards
	}
	return guards[:n]
}

// replaceProbePayload swaps the payload value inside a probe URL's query string
// (the last "=" value of the first parameter) so a payload variant reuses the
// exact request shape the primary probe used.
func replaceProbePayload(probeURL, payload string) string {
	if probeURL == "" || payload == "" {
		return probeURL
	}
	base, frag, hasFrag := strings.Cut(probeURL, "#")
	urlPart, query, hasQuery := strings.Cut(base, "?")
	if !hasQuery {
		return probeURL
	}
	esc := url.QueryEscape(payload)
	parts := strings.Split(query, "&")
	done := false
	for i, p := range parts {
		k, _, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		parts[i] = k + "=" + esc
		done = true
		break
	}
	if !done {
		parts = append(parts, "probe="+esc)
	}
	out := urlPart + "?" + strings.Join(parts, "&")
	if hasFrag {
		out += "#" + frag
	}
	return out
}

func runProbe(ctx context.Context, client *http.Client, p *Probe) (bool, string) {
	var body io.Reader
	if strings.TrimSpace(p.Body) != "" {
		body = strings.NewReader(p.Body)
	}
	req, err := http.NewRequestWithContext(ctx, firstNonEmpty(p.Method, http.MethodGet), p.URL, body)
	if err != nil {
		return false, "invalid probe: " + err.Error()
	}
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, "request failed: " + err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	text := string(raw)
	statusOK := len(p.ExpectStatus) == 0
	if len(p.ExpectStatus) > 0 {
		for _, want := range p.ExpectStatus {
			if resp.StatusCode == want {
				statusOK = true
				break
			}
		}
	}
	if !statusOK {
		return false, fmt.Sprintf("HTTP %d (expected %v)", resp.StatusCode, p.ExpectStatus)
	}
	for _, want := range p.BodyContains {
		if !strings.Contains(text, want) {
			return false, fmt.Sprintf("HTTP %d; body does not contain %q", resp.StatusCode, want)
		}
	}
	if p.BodyRegex != "" {
		re, err := regexp.Compile(p.BodyRegex)
		if err != nil {
			return false, "invalid probe regex: " + err.Error()
		}
		if !re.MatchString(text) {
			return false, fmt.Sprintf("HTTP %d; body did not match probe pattern", resp.StatusCode)
		}
	}
	evidence := fmt.Sprintf("HTTP %d from %s", resp.StatusCode, p.URL)
	if len(raw) > 0 {
		ev := strings.TrimSpace(text)
		if len(ev) > 300 {
			ev = ev[:300]
		}
		evidence += " · " + strings.ReplaceAll(ev, "\n", " ")
	}
	return true, evidence
}
