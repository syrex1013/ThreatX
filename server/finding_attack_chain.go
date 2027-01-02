package server

import (
	"log/slog"

	"encoding/json"
	"fmt"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// Auto attack-chain continuation (PLAN.md). A finding that reached the machine
// verified state with proven impact spawns follow-up exploitation intents from
// a deduplicated, evidence-backed template. Spawns run inside the finding's own
// task through the same follow-up path as the manual "deepen" action: they
// inherit the task's scope and target gate by construction, and task admission
// keeps the concurrency/budget limits in force. A finding that was never
// confirmed MUST NOT spawn active exploitation.

// maxAttackChainStepsPerFinding caps how many follow-up intents one finding may
// ever spawn, no matter how often it is re-confirmed.
const maxAttackChainStepsPerFinding = 4

// A confirmed finding needs the declared proof-of-exploitation floor
// (verificationMinPOE) before its chain may spawn. A completed reproduced
// retest is accepted instead: it is an independent proof that carries no
// declared POE.

// attackChain picks the deduplicated chain template and its ordered steps for
// one confirmed finding. The last case is the conservative default for a
// finding whose impact is already proven but whose class has no dedicated
// chain.
func attackChain(vulnClass string) (template string, steps []string) {
	c := strings.ToLower(strings.TrimSpace(vulnClass))
	switch {
	case strings.Contains(c, "sql"):
		return "sqli-exfiltration-pivot", []string{
			"Chain the confirmed SQL injection into data exfiltration: read schemas and tables through the proven technique and extract a bounded sample of sensitive rows from in-scope data.",
			"Reuse any credentials or session material recovered through the confirmed SQL injection against in-scope login surfaces; stop at the first working pair and record the negative results for the rest.",
			"From the recovered access, map and validate lateral movement to in-scope hosts reachable with that identity; record the hosts, services and credentials that worked.",
		}
	case strings.Contains(c, "upload"), strings.Contains(c, "rce"),
		strings.Contains(c, "command"), strings.Contains(c, "deserializ"):
		return "upload-rce-shell", []string{
			"Turn the confirmed upload/execution primitive into a stable command channel on the affected in-scope host and capture proof of execution.",
			"Use the command channel to enumerate local privilege level and reachable in-scope internal services, recording what the current access can already reach.",
		}
	case strings.Contains(c, "credential"), strings.Contains(c, "auth"),
		strings.Contains(c, "session"), strings.Contains(c, "jwt"), strings.Contains(c, "ssrf"):
		return "credential-reuse-lateral", []string{
			"Reuse the confirmed credential or access primitive against the in-scope services and login surfaces it unlocks; stop at the first working pair and record the negative results.",
			"From the access that worked, validate which in-scope hosts accept it and record the pivot path with the evidence for each hop.",
		}
	}
	return "impact-escalation", []string{
		"Escalate the confirmed finding into demonstrated business impact inside the task's approved scope and retain reproducible evidence for each step.",
	}
}

// findingSpawnsActiveExploitation decides whether a finding may spawn
// follow-up exploitation. Fail closed: anything but a verified High/Critical
// finding with proven evidence is refused.
func findingSpawnsActiveExploitation(f *db.DBFinding, reproducedRetest bool) bool {
	if f == nil || f.TaskID == nil || f.NodeID == nil {
		return false
	}
	if f.VerificationStatus != db.VerificationVerified {
		return false
	}
	if f.Severity != db.SeverityCritical && f.Severity != db.SeverityHigh {
		return false
	}
	if strings.TrimSpace(f.Evidence) == "" {
		return false
	}
	return f.PoELevel >= verificationMinPOE || reproducedRetest
}

// continueAttackChain is the hook every verified transition funnels through.
// It is idempotent: each (finding, template, step) is claimed once in
// finding_attack_chains, so a repeated confirmation spawns nothing new.
func (s *Server) continueAttackChain(findingID int64) {
	if s == nil || s.m == nil || s.engine == nil || findingID <= 0 {
		return
	}
	pg := s.m.PG()
	if pg == nil {
		return
	}
	f, err := pg.GetFinding(findingID)
	if err != nil {
		slog.Info(fmt.Sprintf("[attack-chain] finding %d read: %v", findingID, err))
		return
	}
	if f == nil {
		return
	}
	reproduced := false
	if f.VerificationStatus == db.VerificationVerified && f.PoELevel < verificationMinPOE {
		if reproduced, err = pg.FindingHasReproducedRetest(findingID); err != nil {
			slog.Info(fmt.Sprintf("[attack-chain] finding %d retest read: %v", findingID, err))
			return
		}
	}
	if !findingSpawnsActiveExploitation(f, reproduced) {
		return
	}
	t, ok := s.m.Task(i64s(*f.TaskID))
	if !ok || t == nil {
		return
	}
	template, steps := attackChain(f.VulnClass)
	for i, step := range steps {
		reservation, fresh, err := pg.ReserveFindingAttackChainStep(findingID, template, i+1, maxAttackChainStepsPerFinding)
		if err != nil {
			slog.Info(fmt.Sprintf("[attack-chain] finding %d step %s/%d claim: %v", findingID, template, i+1, err))
			return
		}
		if !fresh {
			continue
		}
		s.spawnAttackChainStep(t, f, template, i, len(steps), step, reservation)
	}
}

// spawnAttackChainStep creates one follow-up intent under the finding's own
// task, admits the task, and publishes the committed audit row once. The claim
// is released when the intent is rolled back, so a later confirmation may retry
// that step; an intent that survives keeps its claim attached.
func (s *Server) spawnAttackChainStep(t *Task, f *db.DBFinding, template string, index, total int, step string, reservation int64) {
	pg := s.m.PG()
	if !s.engine.beginTaskOperation(t.ID) {
		if err := pg.ReleaseFindingAttackChainStep(reservation); err != nil {
			slog.Info(fmt.Sprintf("[attack-chain] finding %d step %s/%d release: %v", f.ID, template, index+1, err))
		}
		return
	}
	defer s.engine.decInflight(t.ID)

	metadata, _ := json.Marshal(map[string]any{
		"source_finding_id":     f.ID,
		"attack_chain_template": template,
		"attack_chain_step":     index + 1,
		"attack_chain_steps":    total,
	})
	audit := db.Activity{
		Worker:   "system",
		Kind:     "text",
		Summary:  fmt.Sprintf("auto attack-chain %s step %d/%d", template, index+1, total),
		Detail:   step,
		Metadata: metadata,
	}
	intentID, audit, err := t.Store.AddFindingFollowUpIntent(f.ID, *f.NodeID, step, audit)
	if err != nil {
		slog.Info(fmt.Sprintf("[attack-chain] finding %d step %s/%d intent: %v", f.ID, template, index+1, err))
		if rerr := pg.ReleaseFindingAttackChainStep(reservation); rerr != nil {
			slog.Info(fmt.Sprintf("[attack-chain] finding %d step %s/%d release: %v", f.ID, template, index+1, rerr))
		}
		return
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		if rollbackErr := t.Store.DiscardOpenIntent(intentID); rollbackErr != nil {
			// The intent survived the rollback: keep its claim attached so the
			// step is never spawned a second time.
			slog.Info(fmt.Sprintf("[attack-chain] finding %d step %s/%d discard: %v", f.ID, template, index+1, rollbackErr))
			if aerr := pg.AttachFindingAttackChainIntent(reservation, intentID); aerr != nil {
				slog.Info(fmt.Sprintf("[attack-chain] finding %d step %s/%d attach: %v", f.ID, template, index+1, aerr))
			}
			return
		}
		if rerr := pg.ReleaseFindingAttackChainStep(reservation); rerr != nil {
			slog.Info(fmt.Sprintf("[attack-chain] finding %d step %s/%d release: %v", f.ID, template, index+1, rerr))
		}
		slog.Info(fmt.Sprintf("[attack-chain] finding %d step %s/%d admission: %v", f.ID, template, index+1, err))
		return
	}
	if err := pg.AttachFindingAttackChainIntent(reservation, intentID); err != nil {
		// The claim stays unattached, so the unique row still blocks a respawn.
		slog.Info(fmt.Sprintf("[attack-chain] finding %d step %s/%d attach: %v", f.ID, template, index+1, err))
	}
	// The audit row committed atomically with the intent. Publish that exact
	// row; emitActivity would insert a second copy.
	s.engine.Broadcaster().Publish(t.ID, audit)
	s.engine.touch(t.ID)
}
