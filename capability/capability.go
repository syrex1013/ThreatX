// Package capability models exploit chaining as typed capabilities over
// security objects: a component provides actions (e.g. redirect:control on
// http.response) and assumes preconditions; a rule composes components when
// their provided actions satisfy its need list on the same object.
//
// Planning is backward from an impact rule: findings/facts become components,
// complete matches become chain intents, partial matches become discovery
// intents naming the missing capability.
package capability

import (
	"fmt"
	"sort"
	"strings"
)

// Action is one typed capability: a verb over a security object.
type Action struct {
	Verb   string `json:"verb"`
	Object string `json:"object"`
}

func (a Action) String() string { return a.Verb + ":" + a.Object }

// Component is a finding or fact mapped to what it provides and requires.
type Component struct {
	ID       int64
	Class    string
	Summary  string
	Provides []Action
	Requires []Action
}

// Profile describes the typed capabilities a signal class provides/assumes.
type Profile struct {
	Class    string
	Provides []Action
	Requires []Action
	Impact   string
}

func A(verb, object string) Action { return Action{Verb: verb, Object: object} }

// Profiles maps signal classes (the classifier's kinds and chains' class names)
// to typed actions. Keep class names lowercase snake_case.
var Profiles = map[string]Profile{
	"open_redirect": {Class: "open_redirect", Provides: []Action{A("redirect", "control")}, Impact: "control where a victim browser is sent"},
	"weak_cors":     {Class: "weak_cors", Provides: []Action{A("read", "response")}, Impact: "read cross-origin responses"},
	"ssrf":          {Class: "ssrf", Provides: []Action{A("fetch", "url")}, Impact: "make the server fetch internal URLs"},
	"info_leak":     {Class: "info_leak", Provides: []Action{A("read", "data"), A("read", "secret")}, Impact: "read identifiers/secrets"},
	"idor": {Class: "idor", Provides: []Action{A("read", "object")},
		Requires: []Action{A("read", "identifier")}, Impact: "read another tenant's object"},
	"auth_token": {Class: "auth_token", Provides: []Action{A("hold", "credential")},
		Requires: []Action{A("redirect", "control")}, Impact: "hold a session/token credential"},
	"csrf": {Class: "csrf", Provides: []Action{A("write", "action")},
		Requires: []Action{A("hold", "credential")}, Impact: "perform a privileged state change"},
	"self_xss": {Class: "self_xss", Provides: []Action{A("execute", "script")},
		Impact: "execute script in a browser session"},
	"takeover": {Class: "takeover", Provides: []Action{A("hold", "credential"), A("administer", "account")}, Impact: "account takeover"},
}

// Aliases maps finding/fact class spellings to profile classes.
var Aliases = map[string]string{
	"open_redirect": "open_redirect", "openredirect": "open_redirect", "redirect": "open_redirect",
	"weak_cors": "weak_cors", "cors": "weak_cors",
	"ssrf": "ssrf", "server_side_request_forgery": "ssrf",
	"info_leak": "info_leak", "infoleak": "info_leak", "information_disclosure": "info_leak",
	"secret": "info_leak", "secrets": "info_leak", "identifier_leak": "info_leak",
	"idor": "idor", "bola": "idor", "object_reference": "idor",
	"auth_token": "auth_token", "oauth": "auth_token", "jwt": "auth_token", "session_token": "auth_token",
	"auth_bypass": "auth_token", "session": "auth_token", "credential": "auth_token",
	"csrf":     "csrf",
	"self_xss": "self_xss", "xss": "self_xss", "stored_xss": "self_xss", "storedxss": "self_xss",
	"reflected_xss": "self_xss", "dom_xss": "self_xss",
	"takeover": "takeover", "subdomain_takeover": "takeover",
}

// ProfileFor returns the profile for a signal class, normalizing aliases.
func ProfileFor(kind string) (Profile, bool) {
	k := strings.ToLower(strings.TrimSpace(kind))
	if p, ok := Profiles[k]; ok {
		return p, true
	}
	if mapped, ok := Aliases[k]; ok {
		if p, ok := Profiles[mapped]; ok {
			return p, true
		}
	}
	// multi-word class names: try each token and the joined form
	tokens := strings.FieldsFunc(k, func(r rune) bool { return r < 'a' || r > 'z' })
	for _, token := range tokens {
		if mapped, ok := Aliases[token]; ok {
			if p, ok := Profiles[mapped]; ok {
				return p, true
			}
		}
		if p, ok := Profiles[token]; ok {
			return p, true
		}
	}
	if len(tokens) > 0 {
		joined := strings.Join(tokens, "_")
		if mapped, ok := Aliases[joined]; ok {
			if p, ok := Profiles[mapped]; ok {
				return p, true
			}
		}
	}
	return Profile{}, false
}

// ComponentFor builds a component from a class and summary.
func ComponentFor(id int64, class, summary string) (Component, bool) {
	p, ok := ProfileFor(class)
	if !ok {
		return Component{}, false
	}
	return Component{ID: id, Class: p.Class, Summary: summary, Provides: p.Provides, Requires: p.Requires}, true
}

// Rule is one typed composition: every action in Need must be provided by a
// distinct component; the match reaches Impact.
type Rule struct {
	ID            string
	Need          []Action
	Impact        string
	Hint          string
	DiscoverClass string // class to look for when the rule is partially matched
}

// Rules are the typed chain compositions used for both matching and backward
// discovery. They replace hardcoded class-pair keyword lists.
var Rules = []Rule{
	{ID: "redirect-credential", Need: []Action{A("redirect", "control"), A("hold", "credential")},
		Impact: "account takeover via OAuth/token leak through the redirect", DiscoverClass: "auth_token",
		Hint: "leak OAuth/token/authorization codes through the redirect to achieve account takeover"},
	{ID: "data-idor", Need: []Action{A("read", "data"), A("read", "object")},
		Impact: "tenant data access using leaked identifiers", DiscoverClass: "idor",
		Hint: "use leaked internal/user identifiers to access another tenant's objects"},
	{ID: "xss-credential", Need: []Action{A("execute", "script"), A("hold", "credential")},
		Impact: "account takeover via stored XSS", DiscoverClass: "auth_token",
		Hint: "check whether the persisted self-XSS renders/executes for another user or an admin view (stored XSS -> session/ATO)"},
	{ID: "cors-credential", Need: []Action{A("read", "response"), A("hold", "credential")},
		Impact: "credentialed cross-origin read", DiscoverClass: "auth_token",
		Hint: "check whether credentialed cross-origin reads expose authenticated sensitive data"},
	{ID: "ssrf-secret", Need: []Action{A("fetch", "url"), A("read", "secret")},
		Impact: "internal metadata/credential extraction", DiscoverClass: "info_leak",
		Hint: "use the SSRF sink to reach internal metadata/services and extract credentials or tokens"},
	{ID: "csrf-credential", Need: []Action{A("write", "action"), A("hold", "credential")},
		Impact: "privileged state change", DiscoverClass: "auth_token",
		Hint: "chain the CSRF state change with a privileged session to escalate or take over the account"},
	{ID: "redirect-data", Need: []Action{A("redirect", "control"), A("read", "data")},
		Impact: "token/identifier leak via Referer or Location", DiscoverClass: "info_leak",
		Hint: "check whether the redirect leaks internal URLs/tokens in Referer or Location to an attacker-controlled host"},
	{ID: "data-credential", Need: []Action{A("read", "data"), A("hold", "credential")},
		Impact: "session/account takeover from leaked tokens", DiscoverClass: "auth_token",
		Hint: "check whether leaked tokens/keys/identifiers enable session or account takeover"},
}

// Match is a complete typed composition.
type Match struct {
	Rule    Rule
	Sources []Component // one per Need action, in Need order
}

// Gap is a partially satisfied rule: the missing actions are discovery targets.
type Gap struct {
	Rule    Rule
	Present []Component
	Missing []Action
}

// satisfies reports whether a provided action covers a needed one. The object
// "*" matches any object.
func satisfies(have, need Action) bool {
	if have.Verb != need.Verb {
		return false
	}
	return have.Object == need.Object || have.Object == "*" || need.Object == "*"
}

func provides(c Component, need Action) bool {
	for _, have := range c.Provides {
		if satisfies(have, need) {
			return true
		}
	}
	return false
}

// Plan finds complete typed compositions among components, plus partial matches
// that become capability-seeking discovery gaps. One match per distinct source
// combination, deterministic order, bounded by limit.
func Plan(components []Component, limit int) ([]Match, []Gap) {
	if limit <= 0 {
		return nil, nil
	}
	sorted := append([]Component(nil), components...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].ID != sorted[j].ID {
			return sorted[i].ID < sorted[j].ID
		}
		return sorted[i].Class < sorted[j].Class
	})
	var matches []Match
	var gaps []Gap
	seenMatch := map[string]bool{}
	seenGap := map[string]bool{}
	for _, rule := range Rules {
		if len(matches) >= limit {
			break
		}
		lists := make([][]Component, len(rule.Need))
		for i, need := range rule.Need {
			for _, c := range sorted {
				if provides(c, need) {
					lists[i] = append(lists[i], c)
				}
			}
		}
		picked := make([]Component, 0, len(rule.Need))
		used := map[int64]bool{}
		var walk func(needIdx int)
		walk = func(needIdx int) {
			if len(matches) >= limit {
				return
			}
			if needIdx == len(rule.Need) {
				key := rule.ID
				for _, c := range picked {
					key += fmt.Sprintf("|%d", c.ID)
				}
				if seenMatch[key] {
					return
				}
				seenMatch[key] = true
				matches = append(matches, Match{Rule: rule, Sources: append([]Component(nil), picked...)})
				return
			}
			for _, c := range lists[needIdx] {
				if used[c.ID] {
					continue
				}
				used[c.ID] = true
				picked = append(picked, c)
				walk(needIdx + 1)
				picked = picked[:len(picked)-1]
				delete(used, c.ID)
				if len(matches) >= limit {
					return
				}
			}
		}
		walk(0)
		// Partial matches: some needs satisfied, at least one missing.
		var missing []Action
		var missingIdx []int
		for i, l := range lists {
			if len(l) == 0 {
				missing = append(missing, rule.Need[i])
				missingIdx = append(missingIdx, i)
			}
		}
		if len(missing) == 0 || len(missing) == len(rule.Need) {
			continue
		}
		var presentIdx []int
		for i := range rule.Need {
			if len(lists[i]) > 0 {
				presentIdx = append(presentIdx, i)
			}
		}
		// One gap per present source combination (bounded).
		combo := make([]Component, 0, len(presentIdx))
		used = map[int64]bool{}
		var walkGap func(pos int)
		walkGap = func(pos int) {
			if len(gaps) >= limit {
				return
			}
			if pos == len(presentIdx) {
				key := rule.ID + "|" + actionsKey(missing)
				for _, c := range combo {
					key += fmt.Sprintf("|%d", c.ID)
				}
				if seenGap[key] {
					return
				}
				seenGap[key] = true
				gaps = append(gaps, Gap{Rule: rule, Present: append([]Component(nil), combo...), Missing: append([]Action(nil), missing...)})
				return
			}
			for _, c := range lists[presentIdx[pos]] {
				if used[c.ID] {
					continue
				}
				used[c.ID] = true
				combo = append(combo, c)
				walkGap(pos + 1)
				combo = combo[:len(combo)-1]
				delete(used, c.ID)
				if len(gaps) >= limit {
					return
				}
			}
		}
		walkGap(0)
	}
	return matches, gaps
}

func actionsKey(actions []Action) string {
	parts := make([]string, len(actions))
	for i, a := range actions {
		parts[i] = a.String()
	}
	return strings.Join(parts, ",")
}

// MissingSatisfiedBySource reports whether another component could provide all
// missing actions (used to avoid emitting permanently empty discovery gaps).
func MissingSatisfiedByAny(missing []Action, components []Component) bool {
	for _, need := range missing {
		ok := false
		for _, c := range components {
			if provides(c, need) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
