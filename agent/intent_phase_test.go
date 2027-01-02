package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

func TestClassifyActionCategory(t *testing.T) {
	cases := map[string]string{
		"Enumerate subdomains of example.com":              ActionSubdomainEnum,
		"Directory brute-force /admin paths with wordlist": ActionDirSweep,
		"Fingerprint tech stack and server version":        ActionTechFingerprint,
		"Passive OSINT via wayback and GitHub leak search": ActionPassiveOSINT,
		"Test login authentication and session handling":   ActionAuthCheck,
		"Probe /api/users/1 for IDOR cross-tenant access":  ActionAccessControl,
		"SQL injection in search parameter":                ActionInputValidation,
		"Race condition on checkout coupon redemption":     ActionBusinessLogic,
		"GraphQL introspection misconfiguration audit":     ActionConfigAudit,
		"Verify and reproduce prior SSRF finding":          ActionVerify,
	}
	for in, want := range cases {
		if got := ClassifyActionCategory(in); got != want {
			t.Errorf("ClassifyActionCategory(%q)=%s want %s", in, got, want)
		}
	}
}

func TestDiscoveryBudgetPhaseGateAndOverride(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "planner")
	taskID, _ := ts.TaskID()
	if taskID <= 0 {
		t.Fatal("guard task store must have a task id")
	}
	// Disable any prior override.
	_, _ = ts.DB().Exec(`DELETE FROM settings WHERE key IN ('discovery_budget_ratio', $1)`, "task_discovery_budget_ratio_"+itoa64(taskID))
	t.Cleanup(func() {
		_, _ = ts.DB().Exec(`DELETE FROM settings WHERE key=$1`, "task_discovery_budget_ratio_"+itoa64(taskID))
	})

	// First intent: discovery (1/1 hits 25% cap immediately).
	first := callGuardTool(t, tsx.addIntent(), `{"summary":"Enumerate subdomains of example.com","asset_ids":[1]}`)
	if first.IsError {
		t.Fatalf("first discovery intent rejected: %s", first.Flatten())
	}
	// Second discovery intent rejected once cap hit.
	second := callGuardTool(t, tsx.addIntent(), `{"summary":"Directory brute-force example.com with wordlist"}`)
	if !second.IsError || !strings.Contains(second.Flatten(), "PHASE: ACTIVE_TESTING (discovery budget exhausted: 1/1)") {
		t.Fatalf("expected phase gate rejection, got: %s", second.Flatten())
	}
	// Active verification intent is allowed.
	active := callGuardTool(t, tsx.addIntent(), `{"summary":"Test /api/orders/42 for IDOR cross-tenant access"}`)
	if active.IsError {
		t.Fatalf("active intent rejected: %s", active.Flatten())
	}
	// Second-order discovery override requires a fresh parent fact + reason.
	oldFact, err := ts.AddNode(db.KindFact, map[string]any{"summary": "pre-existing fact"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Force the flip timestamp in the future so oldFact predates the phase flip deterministically.
	phaseFlip := ComputePhaseState(ts, taskID).FlipAt
	if phaseFlip.IsZero() {
		t.Fatal("expected phase flip timestamp")
	}
	// New fact created after the flip.
	freshFact, err := ts.AddNode(db.KindFact, map[string]any{"summary": "fresh OpenAPI spec discovered"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Make sure fresh fact is strictly after flip (tests run fast).
	_, _ = ts.DB().Exec(`UPDATE exploration_nodes SET created_at = $2 WHERE id=$1`, freshFact, phaseFlip.Add(1*time.Second))
	body, _ := json.Marshal(map[string]any{
		"summary":                   "Enumerate subdomains of new.example.com from fresh OpenAPI spec",
		"parent_ids":                []int64{oldFact},
		"discovery_override_reason": "newly discovered host",
	})
	rejectedOld := callGuardTool(t, tsx.addIntent(), string(body))
	if !rejectedOld.IsError {
		t.Fatalf("override citing stale parent should fail: %s", rejectedOld.Flatten())
	}
	body2, _ := json.Marshal(map[string]any{
		"summary":                   "Enumerate subdomains of new.example.com from fresh OpenAPI spec",
		"parent_ids":                []int64{freshFact},
		"discovery_override_reason": "newly discovered host",
	})
	allowed := callGuardTool(t, tsx.addIntent(), string(body2))
	if allowed.IsError {
		t.Fatalf("override citing fresh fact must pass: %s", allowed.Flatten())
	}
	header := PhaseHeader(ts, taskID)
	if !strings.HasPrefix(header, "PHASE: ACTIVE_TESTING (discovery budget exhausted: ") {
		t.Fatalf("unexpected header %q", header)
	}
}

func TestCompletedActionLedgerRejectsCanonicalDuplicate(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "planner")
	taskID, _ := ts.TaskID()
	t.Cleanup(func() {
		_, _ = ts.DB().Exec(`DELETE FROM settings WHERE key=$1`, "task_discovery_budget_ratio_"+itoa64(taskID))
	})
	_, _ = ts.DB().Exec(`DELETE FROM settings WHERE key=$1`, "task_discovery_budget_ratio_"+itoa64(taskID))
	if err := ts.DB().SetSetting("task_discovery_budget_ratio_"+itoa64(taskID), "1.0"); err != nil {
		t.Fatal(err)
	}

	first := callGuardTool(t, tsx.addIntent(), `{"summary":"Check access control on https://app.example.com/api/admin for missing auth","asset_ids":[7]}`)
	if first.IsError {
		t.Fatalf("create first: %s", first.Flatten())
	}
	nodes, _ := ts.ListByKind(db.KindIntent, 5)
	if err := ts.SetIntentState(nodes[0].ID, "done"); err != nil {
		t.Fatal(err)
	}
	// Paraphrase with same asset/category (but omit asset_ids so host/path extraction must anchor it).
	dup := callGuardTool(t, tsx.addIntent(), `{"summary":"Verify https://app.example.com/api/admin authorization missing auth bypass"}`)
	if !dup.IsError || !strings.Contains(dup.Flatten(), "Skipped: access_control already completed for") {
		t.Fatalf("expected canonical dedup rejection, got: %s", dup.Flatten())
	}
	// New evidence bypasses the dedup.
	bypass := callGuardTool(t, tsx.addIntent(), `{"summary":"Re-test https://app.example.com/api/admin after auth config change","new_evidence":"deploy v2 changed middleware","asset_ids":[7]}`)
	if bypass.IsError {
		t.Fatalf("new_evidence must bypass canonical dedup: %s", bypass.Flatten())
	}
	ledger := CompletedActionsLedger(ts, taskID, 25)
	if !strings.Contains(ledger, "Completed Actions Ledger") || !strings.Contains(ledger, "access_control") {
		t.Fatalf("ledger missing: %s", ledger)
	}
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }
