package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/syrex1013/ThreatX/capability"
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

// chainSynthesisIntents is the deterministic periodic chain-synthesizer: it
// reads facts and low-severity findings, maps each to typed capabilities
// (provides/requires), and runs the shared capability planner. Complete
// compositions become chain intents; partial matches become capability-gap
// discovery intents. Pure for tests.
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
	if len(signals) == 0 {
		return nil
	}
	components := make([]capability.Component, 0, len(signals))
	summaries := map[int64]string{}
	for _, s := range signals {
		c, ok := capability.ComponentFor(s.SourceID, s.Kind, s.Summary)
		if !ok {
			continue
		}
		components = append(components, c)
		summaries[s.SourceID] = s.Summary
	}
	if len(components) == 0 {
		return nil
	}
	matches, gaps := capability.Plan(components, limit)
	var out []intentItem
	for _, m := range matches {
		if len(out) >= limit {
			break
		}
		names := make([]string, len(m.Sources))
		ids := make([]json.RawMessage, len(m.Sources))
		quotes := make([]string, len(m.Sources))
		for i, c := range m.Sources {
			names[i] = c.Class
			ids[i] = json.RawMessage(fmt.Sprintf("%d", c.ID))
			quotes[i] = fmt.Sprintf("%q", summaries[c.ID])
		}
		summary := fmt.Sprintf("Chain synthesis (%s): %s — test the 2/3-step chain: %s",
			strings.Join(names, " + "), m.Rule.Hint, strings.Join(quotes, " + "))
		out = append(out, intentItem{
			Summary:   truncOutput(summary, 400),
			Priority:  7,
			ParentIDs: ids,
		})
	}
	for _, g := range gaps {
		if len(out) >= limit {
			break
		}
		names := make([]string, len(g.Present))
		ids := make([]json.RawMessage, len(g.Present))
		for i, c := range g.Present {
			names[i] = c.Class
			ids[i] = json.RawMessage(fmt.Sprintf("%d", c.ID))
		}
		missing := make([]string, len(g.Missing))
		for i, a := range g.Missing {
			missing[i] = a.String()
		}
		summary := fmt.Sprintf("Capability gap (%s): %s present — discover %s to reach %s (%s)",
			g.Rule.ID, strings.Join(names, " + "), strings.Join(missing, ", "),
			g.Rule.DiscoverClass, g.Rule.Hint)
		out = append(out, intentItem{
			Summary:   truncOutput(summary, 400),
			Priority:  6,
			ParentIDs: ids,
		})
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
