package agent

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// skillRouteGroups maps intent/goal keywords to skill-name/description tokens.
// Routing only ever selects from the agent's already-visible skills, so role
// visibility stays the hard boundary; this only reorders attention.
var skillRouteGroups = map[string][]string{
	"sql":        {"sqli", "sql-injection", "injection"},
	"inject":     {"injection", "sqli", "xss"},
	"xss":        {"xss", "cross-site", "browser"},
	"idor":       {"idor", "authz", "bola", "tenant"},
	"authz":      {"authz", "idor", "privilege", "tenant"},
	"privilege":  {"privilege", "escalation", "authz"},
	"auth":       {"auth", "session", "oauth", "jwt"},
	"ssrf":       {"ssrf", "server-side", "metadata"},
	"upload":     {"upload", "file-upload"},
	"file":       {"file", "upload", "traversal", "lfi"},
	"traversal":  {"traversal", "lfi", "path"},
	"rce":        {"rce", "remote-code", "exec", "deserial"},
	"api":        {"api"},
	"enumerate":  {"recon", "discovery", "enumerate"},
	"cloud":      {"cloud", "aws", "gcp", "azure", "metadata"},
	"windows":    {"windows", "active-directory", "kerberos", "ad-"},
	"mobile":     {"mobile", "android", "ios"},
	"crypto":     {"crypto", "jwt", "hash"},
	"race":       {"race", "condition"},
	"websocket":  {"websocket", "socket"},
	"graphql":    {"graphql"},
	"logic":      {"business-logic", "logic"},
	"redirect":   {"redirect", "oauth", "open-redirect"},
	"deserial":   {"deserial", "unmarshal", "gadget"},
	"xxe":        {"xxe", "xml"},
	"csrf":       {"csrf", "cross-site"},
	"cors":       {"cors"},
	"saml":       {"saml", "sso", "oauth"},
	"lfi":        {"lfi", "traversal", "include"},
	"password":   {"password", "credential", "auth"},
	"credential": {"credential", "password"},
	"memory":     {"memory", "overflow", "native"},
	"binary":     {"binary", "reverse", "ghidra"},
	"firmware":   {"firmware", "iot", "embedded"},
	"iot":        {"iot", "firmware"},
}

// routeSkillsForIntent scores visible skills against the intent summary and
// goal vulnclasses and returns the top limit. Name hits weigh more than
// description hits; a vulnclass token in the skill name weighs most.
func routeSkillsForIntent(summary string, vulnclasses []string, entries []SkillIndexEntry, limit int) []SkillIndexEntry {
	if limit <= 0 || len(entries) == 0 {
		return nil
	}
	text := strings.ToLower(summary)
	tokens := map[string]bool{}
	for _, vc := range vulnclasses {
		for _, tok := range strings.FieldsFunc(strings.ToLower(vc), func(r rune) bool {
			return r == '-' || r == '_' || r == '/' || r == ' '
		}) {
			if tok != "" {
				tokens[tok] = true
			}
		}
	}
	for key, toks := range skillRouteGroups {
		if strings.Contains(text, key) {
			for _, tok := range toks {
				tokens[tok] = true
			}
		}
	}
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
	}) {
		if len(tok) >= 4 {
			tokens[tok] = true
		}
	}
	if len(tokens) == 0 {
		return nil
	}
	type scored struct {
		e     SkillIndexEntry
		score int
	}
	var ranked []scored
	for _, e := range entries {
		name := strings.ToLower(e.Name)
		desc := strings.ToLower(e.Description)
		score := 0
		for tok := range tokens {
			if strings.Contains(name, tok) {
				score += 3
			}
			if strings.Contains(desc, tok) {
				score++
			}
		}
		if score > 0 {
			ranked = append(ranked, scored{e, score})
		}
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].e.Name < ranked[j].e.Name
	})
	out := make([]SkillIndexEntry, 0, min(limit, len(ranked)))
	for _, r := range ranked[:min(limit, len(ranked))] {
		out = append(out, r.e)
	}
	return out
}

// skillRoutingBlockForWorker renders the routed-skills line for a worker
// launch. Goal vulnclasses come from the task's goal nodes.
func skillRoutingBlockForWorker(entries []SkillIndexEntry, intent *db.Node, ts *db.ExplorationStore) string {
	if len(entries) == 0 || intent == nil {
		return ""
	}
	var vulnclasses []string
	if ts != nil {
		if goals, err := ts.ListByKind(db.KindGoal, 200); err == nil {
			for _, g := range goals {
				var p struct {
					VulnClass string `json:"vulnclass"`
				}
				_ = json.Unmarshal(g.Payload, &p)
				if p.VulnClass != "" {
					vulnclasses = append(vulnclasses, p.VulnClass)
				}
			}
		}
	}
	routed := routeSkillsForIntent(intentSummaryOf(intent), vulnclasses, entries, 5)
	if len(routed) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\nSkills routed to this intent (invoke the matching one first with the Skill tool):")
	for _, e := range routed {
		b.WriteString("\n- " + e.Name)
		if d := clipSkillDesc(e.Description); d != "" {
			b.WriteString(": " + d)
		}
	}
	return fmt.Sprint(b.String())
}
