package server

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

const scannerFactSummary = "trivy: config/kubernetes 18 issue(s) on k8s/deploy.yaml; unverified scanner result"
const scannerFactDetailJSON = `{"target":"k8s/deploy.yaml","class":"config","type":"kubernetes","misconfigurations":[{"id":"KSV-0014","title":"Container running as root","severity":"high","resource":"general","start_line":7}]}`

// seedScannerFinding creates a task, optionally with one trivy fact node, and a
// finding in it with the given POE level.
func seedScannerFinding(t *testing.T, s *Server, withFact bool, poe int) int64 {
	t.Helper()
	pg := s.m.pg
	task, err := pg.CreateTaskWithOptions("scanner receipt", "exercise scanner receipt", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID); _ = pg.Close() })
	if withFact {
		if _, err := pg.Exploration(task.ExplorationID).AddNode(db.KindFact, map[string]any{
			"summary": scannerFactSummary,
			"detail":  strconv.Quote(scannerFactDetailJSON),
			"source":  "tool_output",
		}, 0, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
	}
	fid, err := pg.AddFinding(task.ID, 0, "trivy-misconfig", "privileged pod", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })
	if poe != 0 {
		if err := pg.SetFindingVerification(fid, db.VerificationUnverified, poe, "seeded"); err != nil {
			t.Fatal(err)
		}
	}
	return fid
}

func scannerTestServer(t *testing.T) *Server {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{ctx: context.Background(), m: &Manager{pg: pg}}
}

func TestAssessScannerFindingVerification(t *testing.T) {
	s := scannerTestServer(t)

	verifiedID := seedScannerFinding(t, s, true, 3)
	status, _ := s.assessScannerFindingVerification(t.Context(), verifiedID, []string{`"id":"KSV-0014"`})
	if status != db.VerificationVerified {
		t.Fatalf("verbatim quote: status=%q want verified", status)
	}

	missingID := seedScannerFinding(t, s, true, 3)
	status, note := s.assessScannerFindingVerification(t.Context(), missingID, []string{"KSV-9999 not present anywhere"})
	if status != db.VerificationUnverified || !strings.Contains(note, "quote not found in scanner evidence") {
		t.Fatalf("absent quote: status=%q note=%q", status, note)
	}

	lowPoEID := seedScannerFinding(t, s, true, 2)
	status, note = s.assessScannerFindingVerification(t.Context(), lowPoEID, []string{`"id":"KSV-0014"`})
	if status != db.VerificationUnverified || !strings.Contains(note, "POE L2 below L3") {
		t.Fatalf("poe2: status=%q note=%q", status, note)
	}

	noFactID := seedScannerFinding(t, s, false, 3)
	status, note = s.assessScannerFindingVerification(t.Context(), noFactID, []string{`"id":"KSV-0014"`})
	if status != db.VerificationUnverified || !strings.Contains(note, "no scanner evidence bound") {
		t.Fatalf("no facts: status=%q note=%q", status, note)
	}

	status, _ = s.assessScannerFindingVerification(t.Context(), verifiedID, nil)
	if status != db.VerificationUnverified {
		t.Fatalf("no quotes: status=%q want unverified", status)
	}

	status, _ = s.assessScannerFindingVerification(t.Context(), 999999999, []string{`"id":"KSV-0014"`})
	if status != db.VerificationNotAssessed {
		t.Fatalf("missing finding: status=%q want not_assessed", status)
	}
}
