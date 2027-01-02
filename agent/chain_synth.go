package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// chainSynthesisSignal is one low-severity fact/finding class that becomes
// dangerous only when composed with another signal.
type chainSynthesisSignal struct {
	Kind     string
	Summary  string
	SourceID int64
	IsFact   bool
}

func classifyChainSignal(summary string) string {
	low := strings.ToLower(summary)
	switch {
	case strings.Contains(low, "open redirect") || strings.Contains(low, "url redirect"):
		return "open_redirect"
	case strings.Contains(low, "self-xss") || strings.Contains(low, "self xss"):
		return "self_xss"
	case strings.Contains(low, "cors") || strings.Contains(low, "access-control-allow-origin"):
		return "weak_cors"
	case strings.Contains(low, "ssrf") || strings.Contains(low, "server-side request"):
		return "ssrf"
	case strings.Contains(low, "info leak") || strings.Contains(low, "information disclosure") ||
		strings.Contains(low, "internal id") || strings.Contains(low, "user id leak") ||
		strings.Contains(low, "stack trace") || strings.Contains(low, "debug endpoint") ||
		strings.Contains(low, "api key") || strings.Contains(low, "secret leak"):
		return "info_leak"
	case strings.Contains(low, "idor") || strings.Contains(low, "bola") || strings.Contains(low, "object reference"):
		return "idor"
	case strings.Contains(low, "oauth") || strings.Contains(low, "jwt") || strings.Contains(low, "session token") || strings.Contains(low, "auth bypass"):
		return "auth_token"
	case strings.Contains(low, "csrf"):
		return "csrf"
	case strings.Contains(low, "subdomain takeover"):
		return "takeover"
	}
	return ""
}

var chainTemplates = []struct {
	a, b   string
	impact string
}{
	{"open_redirect", "auth_token", "leak OAuth/token/authorization codes through the redirect to achieve account takeover"},
	{"info_leak", "idor", "use leaked internal/user identifiers to access another tenant's objects"},
	{"self_xss", "auth_token", "check whether the persisted self-XSS renders/executes for another user or an admin view (stored XSS -> session/ATO)"},
	{"weak_cors", "auth_token", "check whether credentialed cross-origin reads expose authenticated sensitive data"},
	{"ssrf", "info_leak", "use the SSRF sink to reach internal metadata/services and extract credentials or tokens"},
	{"csrf", "auth_token", "chain the CSRF state change with a privileged session to escalate or take over the account"},
	{"open_redirect", "info_leak", "check whether the redirect leaks internal URLs/tokens in Referer or Location to an attacker-controlled host"},
	{"info_leak", "auth_token", "check whether leaked tokens/keys/identifiers enable session or account takeover"},
}

// chainSynthesisIntents is the deterministic periodic chain-synthesizer: it
// reads facts and low-severity findings, identifies 2-step/3-step compositions,
// and returns bounded intents. Pure for tests.
func chainSynthesisIntents(facts, findings []*db.Node, limit int) []intentItem {
	if limit <= 0 {
		return nil
	}
	var signals []chainSynthesisSignal
	collect := func(nodes []*db.Node, isFact bool) {
		for _, n := range nodes {
			if n == nil {
				continue
			}
			var p struct {
				Summary  string `json:"summary"`
				Severity string `json:"severity"`
			}
			if json.Unmarshal(n.Payload, &p) != nil || strings.TrimSpace(p.Summary) == "" {
				continue
			}
			if !isFact {
				sev := strings.ToLower(strings.TrimSpace(p.Severity))
				if sev != "" && sev != "low" && sev != "info" && sev != "informational" && sev != "medium" {
					continue
				}
			}
			kind := classifyChainSignal(p.Summary)
			if kind == "" {
				continue
			}
			signals = append(signals, chainSynthesisSignal{
				Kind: kind, Summary: truncOutput(strings.TrimSpace(p.Summary), 180),
				SourceID: n.ID, IsFact: isFact,
			})
			if len(signals) >= 60 {
				return
			}
		}
	}
	collect(findings, false)
	collect(facts, true)
	if len(signals) < 2 {
		return nil
	}
	seen := map[string]bool{}
	var out []intentItem
	for _, tpl := range chainTemplates {
		if len(out) >= limit {
			break
		}
		var as, bs []chainSynthesisSignal
		for _, s := range signals {
			if s.Kind == tpl.a {
				as = append(as, s)
			}
			if s.Kind == tpl.b {
				bs = append(bs, s)
			}
		}
		if len(as) == 0 || len(bs) == 0 {
			continue
		}
		for _, a := range as {
			if len(out) >= limit {
				break
			}
			for _, b := range bs {
				if len(out) >= limit {
					break
				}
				if a.SourceID == b.SourceID {
					continue
				}
				key := fmt.Sprintf("%s|%s|%d|%d", tpl.a, tpl.b, a.SourceID, b.SourceID)
				if seen[key] {
					continue
				}
				seen[key] = true
				summary := fmt.Sprintf("Chain synthesis (%s + %s): %s — test the 2/3-step chain: %q + %q",
					tpl.a, tpl.b, tpl.impact, a.Summary, b.Summary)
				out = append(out, intentItem{
					Summary:  truncOutput(summary, 400),
					Priority: 7,
					ParentIDs: []json.RawMessage{
						json.RawMessage(fmt.Sprintf("%d", a.SourceID)),
						json.RawMessage(fmt.Sprintf("%d", b.SourceID)),
					},
				})
				break
			}
		}
	}
	return out
}

// emitChainSynthesisIntents runs the periodic chain synthesizer over this
// task's facts and low-severity findings. Churn checks in addOneIntent prevent
// respawning the same composition.
func (t *ToolSet) emitChainSynthesisIntents(limit int) int {
	if t.ts == nil || limit <= 0 {
		return 0
	}
	facts, _ := t.validationFacts()
	findings, _ := t.ts.ListByKind(db.KindFinding, 300)
	n := 0
	for _, it := range chainSynthesisIntents(facts, findings, limit) {
		if _, err := t.addOneIntent(it); err == nil {
			n++
		}
	}
	return n
}
