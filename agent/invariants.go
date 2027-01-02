package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// flowSpec describes a multi-step business flow and the invariants the app
// intends to enforce. The deterministic pre-pass writes these down before any
// fuzzing, then emits targeted violation intents (step-skip, replay, race,
// cross-tenant swap).
type flowSpec struct {
	Name       string   `json:"name"`
	Surface    string   `json:"surface"`
	Invariants []string `json:"invariants"`
}

var flowDefinitions = []struct {
	name       string
	keywords   []string
	invariants []string
}{
	{
		name:     "checkout",
		keywords: []string{"checkout", "cart", "order", "payment", "coupon", "purchase"},
		invariants: []string{
			"order total equals sum of server-priced line items; coupon applies at most once",
			"payment step requires a completed cart/order from the prior step",
			"a user can only read/modify their own orders",
		},
	},
	{
		name:     "invite",
		keywords: []string{"invite", "invitation", "member", "team", "workspace", "join"},
		invariants: []string{
			"an invitation token is single-use and bound to the invited email/org",
			"accepting an invite only grants the role chosen by an authorized inviter",
			"a user cannot invite into or accept into an org they do not belong to",
		},
	},
	{
		name:     "password_reset",
		keywords: []string{"password reset", "forgot", "reset password", "reset-password", "recovery", "reset_token"},
		invariants: []string{
			"a reset token is single-use, short-lived and bound to one account",
			"the new password step requires the token issued by the request step",
			"the response does not reveal whether an account exists",
		},
	},
	{
		name:     "oauth",
		keywords: []string{"oauth", "oidc", "sso", "authorize", "callback", "redirect_uri", "state"},
		invariants: []string{
			"the callback code is single-use and bound to the same client/state/session",
			"redirect_uri is validated against the registered allowlist",
			"the authenticated identity is derived from the provider token, not request parameters",
		},
	},
	{
		name:     "role_upgrade",
		keywords: []string{"role", "upgrade", "admin", "privilege", "permission", "plan", "tier", "subscription"},
		invariants: []string{
			"a user cannot change their own role/plan/tier or another tenant's role",
			"privileged endpoints require the role to be granted server-side",
			"plan limits are enforced server-side on every metered action",
		},
	},
}

var flowViolationTypes = []struct {
	name   string
	action string
}{
	{"step-skipping", "call a later step directly without the prerequisite token/state and check whether the invariant is enforced"},
	{"replay", "replay a previously used token/request/nonce and check whether it is accepted twice"},
	{"race", "send concurrent duplicate requests and check whether a single-use invariant (coupon/credit/token/limit) holds"},
	{"cross-tenant", "swap an identifier/token from user A or org A into user B or org B and check whether the boundary holds"},
}

// containsKeyword matches a flow keyword on word boundaries so "plan" does not
// match "planning", "order" does not match "border", and similar substrings
// cannot manufacture a business-flow invariant model.
func containsKeyword(low, kw string) bool {
	kw = strings.ToLower(strings.TrimSpace(kw))
	if kw == "" {
		return false
	}
	for start := 0; start < len(low); {
		i := strings.Index(low[start:], kw)
		if i < 0 {
			return false
		}
		i += start
		end := i + len(kw)
		beforeOK := i == 0 || !isLowerAlnum(low[i-1])
		afterOK := end == len(low) || !isLowerAlnum(low[end])
		if beforeOK && afterOK {
			return true
		}
		start = i + 1
	}
	return false
}

func isLowerAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// detectFlowInvariants scans surface texts for multi-step business flows and
// returns one invariant model per detected flow (pure, deterministic).
func detectFlowInvariants(texts []string) []flowSpec {
	seen := map[string]bool{}
	var out []flowSpec
	for _, text := range texts {
		low := strings.ToLower(strings.TrimSpace(text))
		if low == "" {
			continue
		}
		for _, def := range flowDefinitions {
			if seen[def.name] {
				continue
			}
			matched := false
			for _, kw := range def.keywords {
				if containsKeyword(low, kw) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			seen[def.name] = true
			surface := strings.TrimSpace(text)
			if len([]rune(surface)) > 160 {
				surface = string([]rune(surface)[:160])
			}
			out = append(out, flowSpec{Name: def.name, Surface: surface, Invariants: append([]string(nil), def.invariants...)})
			if len(out) >= 8 {
				return out
			}
		}
	}
	return out
}

// flowViolationIntents turns one invariant model into targeted violation
// intents. perFlow bounds how many are emitted per flow.
func flowViolationIntents(f flowSpec, perFlow int) []intentItem {
	if perFlow <= 0 {
		return nil
	}
	if perFlow > len(flowViolationTypes) {
		perFlow = len(flowViolationTypes)
	}
	out := make([]intentItem, 0, perFlow)
	for i := 0; i < perFlow; i++ {
		vt := flowViolationTypes[i]
		inv := ""
		if len(f.Invariants) > 0 {
			inv = f.Invariants[i%len(f.Invariants)]
		}
		summary := fmt.Sprintf("Invariant violation probe (%s) on %s flow at %s: %s (invariant: %s)", vt.name, f.Name, f.Surface, vt.action, inv)
		out = append(out, intentItem{Summary: summary, Priority: 7})
	}
	return out
}

// emitInvariantIntents runs the deterministic invariant/state-machine pre-pass:
// it detects multi-step flows from cataloged routes and facts, records one
// invariant-model fact per flow, and emits bounded targeted violation intents.
func (t *ToolSet) emitInvariantIntents(limit int) int {
	if t.ts == nil || limit <= 0 {
		return 0
	}
	var texts []string
	if t.as != nil && t.taskID > 0 {
		if rows, err := t.as.DB().ListRouteCatalog(t.taskID, 200); err == nil {
			for _, r := range rows {
				texts = append(texts, r.URL)
			}
		}
	}
	if facts, err := t.validationFacts(); err == nil {
		for _, f := range facts {
			if f == nil {
				continue
			}
			var p struct {
				Summary string `json:"summary"`
			}
			if json.Unmarshal(f.Payload, &p) == nil && p.Summary != "" {
				texts = append(texts, p.Summary)
			}
		}
	}
	if intents, err := t.validationIntents(); err == nil {
		for _, in := range intents {
			if in == nil {
				continue
			}
			var p struct {
				Summary string `json:"summary"`
			}
			if json.Unmarshal(in.Payload, &p) == nil && p.Summary != "" {
				texts = append(texts, p.Summary)
			}
		}
	}
	flows := detectFlowInvariants(texts)
	if len(flows) == 0 {
		return 0
	}
	covered := map[string]bool{}
	if intents, err := t.validationIntents(); err == nil {
		for _, in := range intents {
			if in == nil {
				continue
			}
			var p struct {
				Summary string `json:"summary"`
			}
			if json.Unmarshal(in.Payload, &p) == nil {
				low := strings.ToLower(p.Summary)
				for _, f := range flows {
					if strings.Contains(low, f.Name) && (strings.Contains(low, "invariant") || strings.Contains(low, "violation probe")) {
						covered[f.Name] = true
					}
				}
			}
		}
	}
	// Also treat an existing invariant-model fact as covering the flow.
	if facts, err := t.validationFacts(); err == nil {
		for _, f := range facts {
			if f == nil {
				continue
			}
			var p struct {
				Subtype string `json:"subtype"`
				Flow    string `json:"flow"`
			}
			if json.Unmarshal(f.Payload, &p) == nil && p.Subtype == "invariant_model" && p.Flow != "" {
				covered[p.Flow] = true
			}
		}
	}
	n := 0
	for _, f := range flows {
		if n >= limit || covered[f.Name] {
			continue
		}
		summary := fmt.Sprintf("Invariants for %s flow at %s: %s", f.Name, f.Surface, strings.Join(f.Invariants, "; "))
		payload := map[string]any{
			"subtype":    "invariant_model",
			"flow":       f.Name,
			"surface":    f.Surface,
			"invariants": f.Invariants,
			"summary":    summary,
			"source":     "inference",
			"confidence": "inferred",
		}
		factID, err := t.ts.AddNode(db.KindFact, payload, 0, "confirmed", "system", nil)
		if err != nil {
			continue
		}
		remaining := limit - n
		perFlow := 2
		if remaining < perFlow {
			perFlow = remaining
		}
		parent := json.RawMessage(fmt.Sprintf("%d", factID))
		for _, it := range flowViolationIntents(f, perFlow) {
			it.ParentIDs = []json.RawMessage{parent}
			if _, err := t.addOneIntent(it); err == nil {
				n++
				if n >= limit {
					break
				}
			}
		}
	}
	return n
}
