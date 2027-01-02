package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

// Action categories used by the phase gate, dedup ledger and technique
// telemetry. Discovery categories are the broad/unanchored ones gated once the
// discovery budget is exhausted.
const (
	ActionSubdomainEnum    = "subdomain_enum"
	ActionDirSweep         = "dir_sweep"
	ActionTechFingerprint  = "tech_fingerprint"
	ActionPassiveOSINT     = "passive_osint"
	ActionAuthCheck        = "auth_check"
	ActionAccessControl    = "access_control"
	ActionInputValidation  = "input_validation"
	ActionBusinessLogic    = "business_logic"
	ActionConfigAudit      = "config_audit"
	ActionVerify           = "verify"
	DefaultDiscoveryBudget = 0.25
)

// ValidIntentActionCategory reports whether s is one of the canonical action
// categories.
func ValidIntentActionCategory(s string) bool {
	switch strings.TrimSpace(s) {
	case ActionSubdomainEnum, ActionDirSweep, ActionTechFingerprint, ActionPassiveOSINT,
		ActionAuthCheck, ActionAccessControl, ActionInputValidation, ActionBusinessLogic,
		ActionConfigAudit, ActionVerify:
		return true
	}
	return false
}

// IsDiscoveryActionCategory reports whether category is a broad/unanchored
// discovery category subject to the discovery budget.
func IsDiscoveryActionCategory(category string) bool {
	switch strings.TrimSpace(category) {
	case ActionSubdomainEnum, ActionDirSweep, ActionTechFingerprint, ActionPassiveOSINT:
		return true
	}
	return false
}

// ClassifyActionCategory deterministically maps an intent summary to one of the
// canonical action_category values.
func ClassifyActionCategory(summary string) string {
	low := strings.ToLower(strings.TrimSpace(summary))
	if low == "" {
		return ActionVerify
	}
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(low, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("subdomain", "dns enumeration", "dns recon", "subdomain takeover", "certificate transparency", "crtsh", "amass", "asset discovery"):
		return ActionSubdomainEnum
	case has("directory", "dir sweep", "dir brute", "content discovery", "wordlist", "gobuster", "ffuf", "feroxbuster", "path brute"):
		return ActionDirSweep
	case has("fingerprint", "tech stack", "technology detect", "version detect", "identify server", "banner grab"):
		return ActionTechFingerprint
	case has("passive osint", "osint", "wayback", "github leak", "dork", "public leak", "search engine"):
		return ActionPassiveOSINT
	case has("verify", "reproduce", "retest", "confirm ", "validation check", "prove "):
		return ActionVerify
	case has("business logic", "race condition", "race ", "coupon", "discount", "checkout", "payment", "refund", "price manipulation", "double spend", "quota bypass", "workflow bypass"):
		return ActionBusinessLogic
	case has("access control", "idor", "bola", "broken object", "authorization bypass", "missing auth", "privilege escalation", "priv esc", "role escalation", "rbac", "cross-tenant", "cross tenant", "admin endpoint", "admin panel", "unauthorized access"):
		return ActionAccessControl
	case has("auth", "login", "logout", "session", "jwt", "oauth", "oidc", "saml", "password", "mfa", "2fa", "otp", "csrf", "token"):
		return ActionAuthCheck
	case has("sqli", "sql injection", "xss", "cross-site scripting", "ssrf", "ssti", "command injection", "rce", "xxe", "path traversal", "lfi", "rfi", "file upload", "injection", "deserialization", "nosql", "ldap injection", "open redirect", "request smuggling", "cache poisoning", "prototype pollution", "mass assignment"):
		return ActionInputValidation
	case has("config", "misconfig", "header", "cors", "tls", "graphql introspection", "openapi", "swagger", "debug endpoint", "exposure", "secret", "api key"):
		return ActionConfigAudit
	}
	if has("enumerate subdomain", "enumerate host", "discover subdomain", "map subdomain") {
		return ActionSubdomainEnum
	}
	if has("enumerate path", "discover path", "discover endpoint", "enumerate endpoint", "crawl", "spider", "sweep") {
		return ActionDirSweep
	}
	if has("recon", "discover", "enumerate", "map ") {
		return ActionDirSweep
	}
	return ActionVerify
}

// intentActionCategory returns the stored category when valid, otherwise the
// deterministic classification of the summary.
func intentActionCategory(summary, stored string) string {
	stored = strings.TrimSpace(stored)
	if ValidIntentActionCategory(stored) {
		return stored
	}
	return ClassifyActionCategory(summary)
}

// discoveryBudgetRatio resolves the per-task ratio override then the global
// system setting, falling back to DefaultDiscoveryBudget.
func discoveryBudgetRatio(pg *db.DB, taskID int64) float64 {
	if pg == nil {
		return DefaultDiscoveryBudget
	}
	keys := []string{}
	if taskID > 0 {
		keys = append(keys, fmt.Sprintf("task_discovery_budget_ratio_%d", taskID))
	}
	keys = append(keys, "discovery_budget_ratio")
	for _, k := range keys {
		if raw, ok, err := pg.GetSetting(k); err == nil && ok {
			if v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil && v > 0 && v <= 1 {
				return v
			}
		}
	}
	return DefaultDiscoveryBudget
}

func intentPayloadCategory(payload map[string]any, summary string) string {
	cat, _ := payload["action_category"].(string)
	return intentActionCategory(summary, cat)
}

// PhaseState summarizes the discovery/active intent split and computes when the
// discovery budget flipped to exhausted (the crossing intent's created_at).
type PhaseState struct {
	Exhausted bool
	Discovery int
	Total     int
	Ratio     float64
	FlipAt    time.Time
}

// ComputePhaseState scans this exploration's intents deterministically.
func ComputePhaseState(ts *db.ExplorationStore, taskID int64) PhaseState {
	st := PhaseState{Ratio: DefaultDiscoveryBudget}
	if ts == nil || ts.DB() == nil {
		return st
	}
	if taskID <= 0 {
		if id, err := ts.TaskID(); err == nil {
			taskID = id
		}
	}
	st.Ratio = discoveryBudgetRatio(ts.DB(), taskID)
	nodes, err := ts.ListByKind(db.KindIntent, 2000)
	if err != nil || len(nodes) == 0 {
		return st
	}
	// ListByKind is id-DESC; walk ascending to find the budget crossing.
	for i := len(nodes) - 1; i >= 0; i-- {
		n := nodes[i]
		if n == nil || n.State == "deleted" {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summary, _ := p["summary"].(string)
		cat := intentPayloadCategory(p, summary)
		st.Total++
		if IsDiscoveryActionCategory(cat) {
			st.Discovery++
		}
		if !st.Exhausted && st.Total > 0 && float64(st.Discovery)/float64(st.Total) >= st.Ratio {
			st.Exhausted = true
			st.FlipAt = n.CreatedAt
		}
	}
	return st
}

// PhaseHeader is the explicit planner header injected at the top of situational
// context once the discovery budget is exhausted.
func PhaseHeader(ts *db.ExplorationStore, taskID int64) string {
	st := ComputePhaseState(ts, taskID)
	if !st.Exhausted {
		return ""
	}
	return fmt.Sprintf("PHASE: ACTIVE_TESTING (discovery budget exhausted: %d/%d)\n", st.Discovery, st.Total)
}

// CompletedActionsLedger renders the compact top-25 completed-action ledger.
func CompletedActionsLedger(ts *db.ExplorationStore, taskID int64, limit int) string {
	if ts == nil || ts.DB() == nil {
		return ""
	}
	if limit <= 0 || limit > 25 {
		limit = 25
	}
	if taskID <= 0 {
		if id, err := ts.TaskID(); err == nil {
			taskID = id
		}
	}
	if taskID <= 0 {
		return ""
	}
	rows, err := ts.DB().ListCompletedActions(taskID, limit)
	if err != nil || len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Completed Actions Ledger — already completed, do NOT re-dispatch]\n")
	for _, r := range rows {
		summary := strings.Join(strings.Fields(r.ResultSummary), " ")
		if len(summary) > 140 {
			summary = summary[:140] + "…"
		}
		fmt.Fprintf(&b, "- (%s, %s): %s\n", r.AssetKey, r.ActionCategory, summary)
	}
	return strings.TrimRight(b.String(), "\n")
}

// checkPhaseGate enforces the discovery budget with the targeted second-order
// override: only a discovery intent citing a fresh parent fact created after the
// phase flip AND carrying discovery_override_reason may pass.
func (t *ToolSet) checkPhaseGate(it intentItem, category string) error {
	if !IsDiscoveryActionCategory(category) {
		return nil
	}
	st := ComputePhaseState(t.ts, t.taskID)
	if !st.Exhausted {
		return nil
	}
	if strings.TrimSpace(it.DiscoveryOverrideReason) != "" {
		parents := pidList(it.ParentIDs)
		for _, pid := range parents {
			n, err := t.ts.GetNode(pid)
			if err != nil || n == nil {
				continue
			}
			if (n.Kind == db.KindFact || n.Kind == db.KindFinding) && (st.FlipAt.IsZero() || n.CreatedAt.After(st.FlipAt)) {
				return nil
			}
		}
	}
	return fmt.Errorf("PHASE: ACTIVE_TESTING (discovery budget exhausted: %d/%d): broad discovery intent (%s) rejected — test already-anchored assets instead; targeted second-order discovery requires a fresh parent_ids fact created after the phase flip plus discovery_override_reason", st.Discovery, st.Total, category)
}

// checkCompletedActionLedger hard-rejects a matching active canonical dedup key.
func (t *ToolSet) checkCompletedActionLedger(it intentItem, category, assetKey, dedupKey string) error {
	if strings.TrimSpace(it.NewEvidence) != "" || strings.TrimSpace(it.ReopenReason) != "" {
		return nil
	}
	if t.ts == nil || t.ts.DB() == nil {
		return nil
	}
	taskID := t.taskID
	if taskID <= 0 {
		if id, err := t.ts.TaskID(); err == nil {
			taskID = id
		}
	}
	if taskID <= 0 {
		return nil
	}
	row, err := t.ts.DB().GetActiveCompletedAction(taskID, dedupKey)
	if err != nil || row == nil {
		return nil
	}
	summary := strings.Join(strings.Fields(row.ResultSummary), " ")
	if len(summary) > 160 {
		summary = summary[:160] + "…"
	}
	return fmt.Errorf("Skipped: %s already completed for %s (%s). Pick a different asset/action or supply new_evidence.", category, assetKey, summary)
}

// evBoost is used by later phases (gap chains / precision bias) to scale a
// deterministic EV score within bounds.
func applyEVMultiplier(ev, mult float64) float64 {
	if mult <= 0 {
		return ev
	}
	return math.Round(ev*mult*1000) / 1000
}

// techniquePrecisionBias returns the bounded per-technique precision multiplier
// (0.7x-1.3x) from the DB telemetry so proven high-signal checks outrank noisy
// techniques.
func techniquePrecisionBias(t *ToolSet, summary string) float64 {
	if t == nil || t.ts == nil || t.ts.DB() == nil {
		return 1.0
	}
	m := t.ts.DB().TechniquePrecisionMultiplier(context.Background(), summary)
	if m < 0.7 {
		return 0.7
	}
	if m > 1.3 {
		return 1.3
	}
	return m
}
