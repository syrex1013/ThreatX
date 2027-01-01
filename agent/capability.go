package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/knowledge"
)

var capabilityStrictOverride atomic.Int32 // 0=env, 1=shadow(false), 2=strict(true)

// SetCapabilityStrictMode overrides shadow vs strict enforcement for tests.
func SetCapabilityStrictMode(strict bool) {
	if strict {
		capabilityStrictOverride.Store(2)
	} else {
		capabilityStrictOverride.Store(1)
	}
}

// ResetCapabilityStrictMode restores env-based capability mode (default shadow).
func ResetCapabilityStrictMode() {
	capabilityStrictOverride.Store(0)
}

func capabilityStrictEnabled() bool {
	switch capabilityStrictOverride.Load() {
	case 1:
		return false
	case 2:
		return true
	default:
		return os.Getenv("THREATX_CAPABILITY_STRICT") == "1"
	}
}

// capabilityBaseVerbs is the controlled base-verb vocabulary for capability
// records. A capability verb is snake_case: a base verb from this set,
// optionally followed by _<object-noun> segments (read_enrolment,
// impersonate_edge). The base verb is what chain rules and strict matching
// join on; the noun suffix stays domain-free text.
var capabilityBaseVerbs = map[string]bool{
	"read": true, "write": true, "modify": true, "create": true, "delete": true,
	"upload": true, "download": true, "execute": true, "run": true,
	"access": true, "use": true, "present": true, "supersede": true,
	"impersonate": true, "authenticate": true, "escalate": true, "bypass": true,
	"leak": true, "disclose": true, "extract": true, "forge": true, "inject": true,
	"pivot": true, "lateral": true, "control": true, "administer": true,
	"decrypt": true, "encrypt": true, "sign": true, "verify": true,
	"enumerate": true, "hold": true, "list": true, "discover": true,
	"dump": true, "scrape": true, "collect": true, "probe": true,
	"fetch": true, "invoke": true, "trigger": true, "approve": true,
	"mint": true, "revoke": true, "rotate": true, "register": true,
	"subscribe": true, "publish": true, "broadcast": true, "spoof": true,
	"hijack": true, "steal": true, "capture": true, "relay": true,
}

// capabilityBaseVerb validates a capability verb's snake_case form and returns
// its base verb. ok=false means the verb is free text or uses an unknown base.
func capabilityBaseVerb(verb string) (string, bool) {
	v := strings.ToLower(strings.TrimSpace(verb))
	if v == "" {
		return "", false
	}
	for i, r := range v {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		case r == '_' && i > 0 && i < len(v)-1:
		default:
			return "", false
		}
	}
	base := v
	if i := strings.IndexByte(v, '_'); i >= 0 {
		base = v[:i]
	}
	if strings.HasSuffix(v, "_") || strings.Contains(v, "__") {
		return "", false
	}
	return base, capabilityBaseVerbs[base]
}

// capabilityStrictOn resolves strict mode for this ToolSet: explicit global
// override (tests) wins, then the per-task flag, then the env default.
func (t *ToolSet) capabilityStrictOn() bool {
	switch capabilityStrictOverride.Load() {
	case 1:
		return false
	case 2:
		return true
	}
	if t != nil && t.capabilityStrictTask {
		return true
	}
	return capabilityStrictEnabled()
}

type capabilityPayload struct {
	Subtype      string   `json:"subtype"`
	Status       string   `json:"status"` // held | required | closed
	Holder       string   `json:"holder"`
	Verb         string   `json:"verb"`
	Object       string   `json:"object"`
	Precondition string   `json:"precondition,omitempty"`
	Evidence     string   `json:"evidence"`
	Confidence   string   `json:"confidence"`
	Verified     bool     `json:"verified"`
	CloseReason  string   `json:"close_reason,omitempty"`
	ProvingIDs   []int64  `json:"proving_ids,omitempty"`
	TrafficRefs  []string `json:"traffic_refs,omitempty"`
}

func isCapabilityNode(n *db.Node) (capabilityPayload, bool) {
	if n == nil || n.Kind != db.KindFact {
		return capabilityPayload{}, false
	}
	var p capabilityPayload
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != db.FactSubtypeCapability {
		return capabilityPayload{}, false
	}
	if p.Status == "" {
		p.Status = "held"
	}
	return p, true
}

func (t *ToolSet) recordCapability() actool.CoreTool {
	return t.writeExpTool("record_capability",
		"Record an exploitation capability (held, required by an open goal, or closed/unreachable) in the exploitation capability ledger (#613). A capability is a power the operator has obtained over the target (an actor can now do an action on an object), not a permission granted to this agent: scope, constraints and the intercept gate remain the agent's permission model. Evidence and confidence are mandatory; held capabilities without a proving finding/fact/traffic reference are stored as unverified and cannot satisfy a goal.",
		obj(map[string]any{
			"status":       map[string]any{"type": "string", "enum": []string{"held", "required", "closed"}, "description": "held (acquired), required (needed by open goal), or closed (proven unreachable)"},
			"holder":       str("actor/principal holding or needing the capability (e.g. member_session, edge_peer)"),
			"verb":         str("action verb (e.g. retire_cert, read_enrolment, impersonate_edge, map_attack_surface)"),
			"object":       str("target object/resource"),
			"precondition": str("optional precondition"),
			"evidence":     str("mandatory: observed evidence or goal requirement rationale"),
			"confidence":   map[string]any{"type": "string", "enum": []string{"observed", "inferred"}, "description": "mandatory confidence level"},
			"proving_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional: finding/fact node IDs proving this capability"},
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional: related asset IDs"},
			"traffic_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional: proving traffic IDs"},
			"close_reason": str("required when status=closed"),
		}, "holder", "verb", "object", "evidence", "confidence"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Status       string            `json:"status"`
				Holder       string            `json:"holder"`
				Verb         string            `json:"verb"`
				Object       string            `json:"object"`
				Precondition string            `json:"precondition"`
				Evidence     string            `json:"evidence"`
				Confidence   string            `json:"confidence"`
				ProvingIDs   []json.RawMessage `json:"proving_ids"`
				AssetIDs     []json.RawMessage `json:"asset_ids"`
				TrafficRefs  []string          `json:"traffic_refs"`
				CloseReason  string            `json:"close_reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			status := strings.ToLower(strings.TrimSpace(a.Status))
			if status == "" {
				status = "held"
			}
			if status != "held" && status != "required" && status != "closed" {
				return actool.Errorf("status must be held, required, or closed"), nil
			}
			if strings.TrimSpace(a.Holder) == "" || strings.TrimSpace(a.Verb) == "" || strings.TrimSpace(a.Object) == "" {
				return actool.Errorf("holder, verb, and object are required"), nil
			}
			if _, ok := capabilityBaseVerb(a.Verb); !ok {
				return actool.Errorf(fmt.Sprintf("verb %q is not in the capability vocabulary: use snake_case <base>[_<noun>] with a known base verb (read/write/execute/access/impersonate/escalate/bypass/leak/extract/control/...)", a.Verb)), nil
			}
			a.Verb = strings.ToLower(strings.TrimSpace(a.Verb))
			a.Holder = strings.ToLower(strings.TrimSpace(a.Holder))
			if strings.TrimSpace(a.Evidence) == "" || strings.TrimSpace(a.Confidence) == "" {
				return actool.Errorf("evidence and confidence are mandatory on a capability"), nil
			}
			if status == "closed" && strings.TrimSpace(a.CloseReason) == "" {
				return actool.Errorf("close_reason is required when status=closed"), nil
			}

			provingIDs := pidList(a.ProvingIDs)
			validProving := make([]int64, 0, len(provingIDs))
			for _, pidv := range provingIDs {
				n, err := t.ts.GetNodeWithSources(pidv)
				if err != nil || n == nil || (n.Kind != db.KindFinding && n.Kind != db.KindFact) {
					return actool.Errorf(fmt.Sprintf("proving_id %d must be an existing finding or fact node", pidv)), nil
				}
				validProving = append(validProving, pidv)
			}
			verified := len(validProving) > 0 || len(a.TrafficRefs) > 0
			if status != "held" {
				verified = false
			}

			p := map[string]any{
				"subtype":      db.FactSubtypeCapability,
				"status":       status,
				"holder":       strings.TrimSpace(a.Holder),
				"verb":         strings.TrimSpace(a.Verb),
				"object":       strings.TrimSpace(a.Object),
				"precondition": strings.TrimSpace(a.Precondition),
				"evidence":     strings.TrimSpace(a.Evidence),
				"confidence":   strings.TrimSpace(a.Confidence),
				"verified":     verified,
			}
			if status == "closed" {
				p["close_reason"] = strings.TrimSpace(a.CloseReason)
			}
			if len(validProving) > 0 {
				p["proving_ids"] = validProving
			}
			if len(a.TrafficRefs) > 0 {
				p["traffic_refs"] = a.TrafficRefs
			}
			anchors := pidList(a.AssetIDs)
			id, err := t.ts.AddNode(db.KindFact, p, 0, "confirmed", "planner", anchors)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			for _, provID := range validProving {
				_ = t.ts.Link(provID, db.RelDerivedFrom, id)
			}
			return jsonResult(map[string]any{
				"id":       id,
				"status":   status,
				"verified": verified,
				"holder":   p["holder"],
				"verb":     p["verb"],
				"object":   p["object"],
			})
		})
}

func (t *ToolSet) checkIntentCapabilities(it intentItem) (warning string, err error) {
	// Reject/flag assuming a closed capability.
	if t.ts != nil && len(it.Consumes) > 0 {
		nodes, _ := t.validationFacts()
		closedByID := map[int64]capabilityPayload{}
		for _, n := range nodes {
			if p, ok := isCapabilityNode(n); ok && p.Status == "closed" {
				closedByID[n.ID] = p
			}
		}
		for _, raw := range it.Consumes {
			if id := pid(raw); id > 0 {
				if cp, closed := closedByID[id]; closed {
					msg := fmt.Sprintf("intent consumes closed capability #%d (%s %s: %s)", id, cp.Verb, cp.Object, cp.CloseReason)
					if t.capabilityStrictOn() {
						return "", fmt.Errorf("%s", msg)
					}
					warning = msg
				}
			}
		}
	}
	if len(it.Gains) == 0 {
		if t.capabilityStrictOn() {
			return "", fmt.Errorf("intent rejected: must declare at least one capability in gains")
		}
		if t.capabilityLedgerInUse() {
			msg := "intent declares no capability gains (shadow capability ledger #613)"
			slog.Warn("[capability] shadow flag on add_intent", "summary", it.Summary, "reason", msg)
			if warning == "" {
				warning = msg
			}
		}
	}
	return warning, nil
}

// capabilityLedgerInUse reports whether the task's fact graph holds any
// capability-ledger nodes. The "no capability gains" shadow warning only
// carries signal once the ledger exists; on tasks that never record
// capabilities it fired on nearly every intent and was pure noise.
func (t *ToolSet) capabilityLedgerInUse() bool {
	if t == nil || t.ts == nil {
		return false
	}
	nodes, err := t.validationFacts()
	if err != nil {
		return false
	}
	for _, n := range nodes {
		if _, ok := isCapabilityNode(n); ok {
			return true
		}
	}
	return false
}

func (t *ToolSet) capabilityOverview() (held, required, closed []map[string]any) {
	if t.ts == nil {
		return nil, nil, nil
	}
	nodes, err := t.ts.ListByKind(db.KindFact, 500)
	if err != nil {
		return nil, nil, nil
	}
	for _, n := range nodes {
		p, ok := isCapabilityNode(n)
		if !ok {
			continue
		}
		m := map[string]any{
			"id":       n.ID,
			"holder":   p.Holder,
			"verb":     p.Verb,
			"object":   p.Object,
			"verified": p.Verified,
		}
		if p.Precondition != "" {
			m["precondition"] = p.Precondition
		}
		switch p.Status {
		case "required":
			required = append(required, m)
		case "closed":
			m["close_reason"] = p.CloseReason
			closed = append(closed, m)
		default:
			held = append(held, m)
		}
	}
	return held, required, closed
}

// capabilityNextVerbs returns the successor capability base verbs for a held
// capability verb. Derived from the knowledge pack's technique overlay
// (produces -> chain_next) so there is a single source of truth; a small
// built-in fallback covers the verbs the overlay does not name (so the chain
// emitter still works when the pack is unavailable).
func capabilityNextVerbs(base string) []string {
	if pack, err := knowledge.Default(); err == nil && pack != nil {
		if next := pack.NextVerbs(base); len(next) > 0 {
			return next
		}
	}
	return capabilityChainFallback[base]
}

// capabilityChainFallback is the minimal successor map used only when the
// knowledge pack yields nothing for a verb.
var capabilityChainFallback = map[string][]string{
	"read":         {"write", "execute", "access"},
	"leak":         {"access", "authenticate"},
	"extract":      {"access", "execute"},
	"impersonate":  {"access", "execute", "escalate"},
	"authenticate": {"access", "read", "execute"},
	"access":       {"read", "write", "execute", "escalate"},
	"upload":       {"execute", "write"},
	"inject":       {"execute", "read", "extract"},
	"bypass":       {"access", "read", "execute"},
	"escalate":     {"control", "administer", "execute"},
	"execute":      {"read", "extract", "escalate", "pivot"},
	"pivot":        {"access", "read", "execute"},
}

// chainReviewMarker prefixes auto-created chain-review intent summaries. The
// prove_goal gate matches this prefix + the finding node id.
const chainReviewMarker = "Chain review finding #"

// IntentSummaryOf returns the intent summary payload field for engine hooks.
func IntentSummaryOf(n *db.Node) string { return intentSummaryOf(n) }

func intentSummaryOf(n *db.Node) string {
	var p struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Summary
}

// emitChainIntents dispatches up to limit deterministic chain-extension
// intents from held verified capabilities whose successor verb is not already
// a required capability. Best-effort; addOneIntent dedupe applies.
func (t *ToolSet) emitChainIntents(limit int) int {
	if t.ts == nil || limit <= 0 {
		return 0
	}
	held, required, _ := t.capabilityOverview()
	requiredBases := map[string]bool{}
	for _, r := range required {
		verb, _ := r["verb"].(string)
		if base, ok := capabilityBaseVerb(verb); ok {
			requiredBases[base] = true
		}
	}
	n := 0
	for _, h := range held {
		if n >= limit {
			break
		}
		if verified, _ := h["verified"].(bool); !verified {
			continue
		}
		verb, _ := h["verb"].(string)
		object, _ := h["object"].(string)
		base, ok := capabilityBaseVerb(verb)
		if !ok {
			continue
		}
		for _, next := range capabilityNextVerbs(base) {
			if requiredBases[next] || next == base {
				continue
			}
			summary := fmt.Sprintf("Chain: %s (%s) enables %s — test whether %s on %s is now reachable and record the resulting capability", verb, object, next, next, object)
			if _, err := t.addOneIntent(intentItem{Summary: summary, Priority: 7}); err == nil {
				n++
			}
			break // one successor per held capability per round
		}
	}
	return n
}

// emitChainReviewIntents creates one chain-review intent per finding that has
// none yet (any state), so composition into deeper chains is considered before
// a goal is proven from the finding. Bounded per round.
func (t *ToolSet) emitChainReviewIntents(limit int) int {
	if t.ts == nil || limit <= 0 {
		return 0
	}
	reviewed := map[int64]bool{}
	for before, more := int64(0), true; more; {
		var nodes []*db.Node
		var err error
		if nodes, more, err = t.ts.ListByKindPage(db.KindIntent, before, 500); err != nil {
			return 0
		}
		for _, in := range nodes {
			before = in.ID
			if id, ok := parseChainReviewFinding(intentSummaryOf(in)); ok {
				reviewed[id] = true
			}
		}
	}
	n := 0
	for before, more := int64(0), true; more && n < limit; {
		var nodes []*db.Node
		var err error
		if nodes, more, err = t.ts.ListByKindPage(db.KindFinding, before, 500); err != nil {
			break
		}
		for _, f := range nodes {
			before = f.ID
			if n >= limit || reviewed[f.ID] {
				continue
			}
			var p struct {
				VulnClass string `json:"vulnclass"`
			}
			_ = json.Unmarshal(f.Payload, &p)
			summary := fmt.Sprintf("%s%d (%s): compose into a deeper chain (access/escalate/execute/pivot) or record why it cannot chain, before goals are proven from it", chainReviewMarker, f.ID, p.VulnClass)
			if _, err := t.addOneIntent(intentItem{
				Summary:   summary,
				Priority:  8,
				ParentIDs: []json.RawMessage{json.RawMessage(fmt.Sprint(f.ID))},
			}); err == nil {
				n++
				reviewed[f.ID] = true
			}
		}
	}
	return n
}

func parseChainReviewFinding(summary string) (int64, bool) {
	if !strings.HasPrefix(summary, chainReviewMarker) {
		return 0, false
	}
	rest := summary[len(chainReviewMarker):]
	end := strings.IndexAny(rest, " (")
	if end <= 0 {
		return 0, false
	}
	var id int64
	if _, err := fmt.Sscan(rest[:end], &id); err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// openChainReview reports whether an open/running chain-review intent exists
// for the finding node. Planner-emitted reviews only: findings proven in the
// same round they were recorded (no review intent yet) are not gated.
func (t *ToolSet) openChainReview(findingNodeID int64) bool {
	if t.ts == nil || findingNodeID <= 0 {
		return false
	}
	for before, more := int64(0), true; more; {
		var nodes []*db.Node
		var err error
		if nodes, more, err = t.ts.ListByKindPage(db.KindIntent, before, 500); err != nil {
			return false
		}
		for _, in := range nodes {
			before = in.ID
			if in.State != "open" && in.State != "running" {
				continue
			}
			if id, ok := parseChainReviewFinding(intentSummaryOf(in)); ok && id == findingNodeID {
				return true
			}
		}
	}
	return false
}
