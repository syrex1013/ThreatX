package server

import (
	"context"
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestAttackChainSelectsEvidenceBackedTemplate(t *testing.T) {
	for _, test := range []struct {
		class, template string
	}{
		{"sql_injection", "sqli-exfiltration-pivot"},
		{"SQLi", "sqli-exfiltration-pivot"},
		{"arbitrary_file_upload", "upload-rce-shell"},
		{"OS command injection", "upload-rce-shell"},
		{"insecure_deserialization", "upload-rce-shell"},
		{"jwt_none_algorithm", "credential-reuse-lateral"},
		{"stored_xss", "impact-escalation"},
	} {
		t.Run(test.class, func(t *testing.T) {
			template, steps := attackChain(test.class)
			if template != test.template || len(steps) == 0 {
				t.Fatalf("attackChain(%q)=(%q,%d steps), want template %q", test.class, template, len(steps), test.template)
			}
			for i, step := range steps {
				if strings.TrimSpace(step) == "" {
					t.Fatalf("template %q step %d is empty", template, i+1)
				}
			}
		})
	}
}

func TestFindingSpawnsActiveExploitationFailsClosed(t *testing.T) {
	taskID, nodeID := int64(1), int64(2)
	verified := &db.DBFinding{TaskID: &taskID, NodeID: &nodeID, Severity: db.SeverityHigh,
		Evidence: "proof body", VerificationStatus: db.VerificationVerified, PoELevel: verificationMinPOE}
	for _, test := range []struct {
		name       string
		mutate     func(*db.DBFinding)
		reproduced bool
		want       bool
	}{
		{name: "verified high with proof", want: true},
		{name: "verified critical", mutate: func(f *db.DBFinding) { f.Severity = db.SeverityCritical }, want: true},
		{name: "reproduced retest substitutes for POE", mutate: func(f *db.DBFinding) { f.PoELevel = 0 }, reproduced: true, want: true},
		{name: "nil finding", mutate: func(f *db.DBFinding) {}, want: false},
		{name: "missing task", mutate: func(f *db.DBFinding) { f.TaskID = nil }, want: false},
		{name: "missing node", mutate: func(f *db.DBFinding) { f.NodeID = nil }, want: false},
		{name: "unverified", mutate: func(f *db.DBFinding) { f.VerificationStatus = db.VerificationUnverified }, want: false},
		{name: "blocked", mutate: func(f *db.DBFinding) { f.VerificationStatus = db.VerificationBlocked }, want: false},
		{name: "false positive", mutate: func(f *db.DBFinding) { f.VerificationStatus = db.VerificationFalsePositive }, want: false},
		{name: "medium", mutate: func(f *db.DBFinding) { f.Severity = db.SeverityMedium }, want: false},
		{name: "low", mutate: func(f *db.DBFinding) { f.Severity = db.SeverityLow }, want: false},
		{name: "no evidence", mutate: func(f *db.DBFinding) { f.Evidence = "  " }, want: false},
		{name: "poe below floor", mutate: func(f *db.DBFinding) { f.PoELevel = verificationMinPOE - 1 }, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "nil finding" {
				if findingSpawnsActiveExploitation(nil, test.reproduced) {
					t.Fatal("nil finding spawned exploitation")
				}
				return
			}
			f := *verified
			if test.mutate != nil {
				test.mutate(&f)
			}
			if got := findingSpawnsActiveExploitation(&f, test.reproduced); got != test.want {
				t.Fatalf("findingSpawnsActiveExploitation=%v want %v", got, test.want)
			}
		})
	}
}

// newAttackChainServer builds a running task with one finding already in the
// requested verification state, so a hook can be exercised without an agent.
func newAttackChainServer(t *testing.T, vulnClass, severity, verification string, poe int) (*Server, *Task, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("attack chain", "follow the confirmed finding", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() { _ = m.pg.DeleteTask(taskID) })
	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "source"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := m.pg.AddFinding(taskID, nodeID, vulnClass, vulnClass, severity, "summary",
		"proof traffic: injected payload returned the extracted row", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteFinding(findingID) })
	if err := m.pg.SetFindingVerification(findingID, verification, poe, ""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // admission is exercised without starting planner/worker work
	return &Server{m: m, engine: NewEngine(m), ctx: ctx}, task, findingID
}

// attackChainClaims reads the provenance rows for one finding, newest step last.
func attackChainClaims(t *testing.T, s *Server, findingID int64) []struct {
	Template string
	Step     int
	Intent   *int64
} {
	t.Helper()
	rows, err := s.m.pg.Query(`SELECT template, step, intent_id FROM finding_attack_chains
		WHERE finding_id=$1 ORDER BY template, step`, findingID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var claims []struct {
		Template string
		Step     int
		Intent   *int64
	}
	for rows.Next() {
		var claim struct {
			Template string
			Step     int
			Intent   *int64
		}
		if err := rows.Scan(&claim.Template, &claim.Step, &claim.Intent); err != nil {
			t.Fatal(err)
		}
		claims = append(claims, claim)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return claims
}

// attackChainIntents counts intents in the finding's own task exploration, so a
// refused spawn stays visible regardless of the state a claimed intent reaches.
func attackChainIntents(t *testing.T, s *Server, taskID int64) int {
	t.Helper()
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes n
		JOIN tasks t ON t.exploration_id=n.exploration_id
		WHERE t.id=$1 AND n.kind='intent'`, taskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestContinueAttackChainSpawnsDeduplicatedIntents(t *testing.T) {
	s, task, findingID := newAttackChainServer(t, "sql_injection", db.SeverityHigh, db.VerificationVerified, verificationMinPOE)
	_, steps := attackChain("sql_injection")

	scopesBefore := 0
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, mustTaskID(t, task.ID)).Scan(&scopesBefore); err != nil {
		t.Fatal(err)
	}

	s.continueAttackChain(findingID)

	claims := attackChainClaims(t, s, findingID)
	if len(claims) != len(steps) {
		t.Fatalf("claims=%d want %d (one per template step): %+v", len(claims), len(steps), claims)
	}
	for i, claim := range claims {
		if claim.Template != "sqli-exfiltration-pivot" || claim.Step != i+1 || claim.Intent == nil {
			t.Fatalf("claim %d missing template/step/intent provenance: %+v", i, claim)
		}
		node, err := task.Store.GetNode(*claim.Intent)
		if err != nil || node == nil {
			t.Fatalf("intent %d node: %+v err=%v", *claim.Intent, node, err)
		}
		if node.Kind != db.KindIntent || node.Origin != "human" || node.Priority != 10 {
			t.Fatalf("intent %d metadata: %+v", *claim.Intent, node)
		}
	}

	// A repeated confirmation must not spawn the same step twice.
	s.continueAttackChain(findingID)
	if again := attackChainClaims(t, s, findingID); len(again) != len(steps) {
		t.Fatalf("re-confirmation added claims: %+v", again)
	}
	if intents := attackChainIntents(t, s, mustTaskID(t, task.ID)); intents != len(steps) {
		t.Fatalf("exploration holds %d intents, want %d", intents, len(steps))
	}

	// Scope is inherited from the task, never widened by a spawn.
	scopesAfter := 0
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, mustTaskID(t, task.ID)).Scan(&scopesAfter); err != nil {
		t.Fatal(err)
	}
	if scopesAfter != scopesBefore {
		t.Fatalf("spawn changed task_scope rows: %d -> %d", scopesBefore, scopesAfter)
	}
}

func TestContinueAttackChainRefusesUnconfirmedFindings(t *testing.T) {
	for _, test := range []struct {
		name         string
		severity     string
		verification string
		poe          int
	}{
		{name: "unverified high", severity: db.SeverityHigh, verification: db.VerificationUnverified, poe: verificationMinPOE},
		{name: "verified medium", severity: db.SeverityMedium, verification: db.VerificationVerified, poe: verificationMinPOE},
		{name: "verified low", severity: db.SeverityLow, verification: db.VerificationVerified, poe: verificationMinPOE},
		{name: "blocked high", severity: db.SeverityHigh, verification: db.VerificationBlocked, poe: verificationMinPOE},
		{name: "false positive high", severity: db.SeverityHigh, verification: db.VerificationFalsePositive, poe: verificationMinPOE},
		{name: "poe below floor", severity: db.SeverityHigh, verification: db.VerificationVerified, poe: verificationMinPOE - 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, task, findingID := newAttackChainServer(t, "sql_injection", test.severity, test.verification, test.poe)
			s.continueAttackChain(findingID)
			if claims := attackChainClaims(t, s, findingID); len(claims) != 0 {
				t.Fatalf("unconfirmed finding spawned chains: %+v", claims)
			}
			if intents := attackChainIntents(t, s, mustTaskID(t, task.ID)); intents != 0 {
				t.Fatalf("intents=%d, want none", intents)
			}
		})
	}
}

func TestContinueAttackChainReleasesClaimWhenTaskIsDeleting(t *testing.T) {
	s, task, findingID := newAttackChainServer(t, "sql_injection", db.SeverityHigh, db.VerificationVerified, verificationMinPOE)
	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("could not install the delete barrier")
	}
	s.continueAttackChain(findingID)
	if claims := attackChainClaims(t, s, findingID); len(claims) != 0 {
		t.Fatalf("a deleting task kept chain claims: %+v", claims)
	}
}
