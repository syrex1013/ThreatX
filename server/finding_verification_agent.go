package server

import (
	"fmt"
	"log/slog"

	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/metrics"
)

// scannerVulnClasses are the vulnclass values (lowercased) whose findings are
// scanner/config-shaped and queue an internal verification at record time.
// trivy-raised findings registered by workers use the trivy-* values.
var scannerVulnClasses = map[string]bool{
	"misconfig": true, "cloud": true, "kubernetes": true, "k8s": true,
	"iac": true, "secret": true, "secrets": true, "dependency": true,
	"supply-chain": true, "sbom": true, "cicd": true, "ci": true,
	"trivy-misconfig": true, "trivy-secret": true, "trivy-vulnerability": true,
}

// autoVerifyRecordedFinding queues an internal verification run for
// critical/high or scanner-class findings at record time. Every failure is
// logged and swallowed; the finding is already persisted.
func (s *Server) autoVerifyRecordedFinding(findingID int64, severity string) {
	pg := s.m.PG()
	if pg == nil {
		return
	}
	f, err := pg.GetFinding(findingID)
	if err != nil || f == nil {
		slog.Info(fmt.Sprintf("[verify] auto-verify skipped for finding %d: %v", findingID, err))
		return
	}
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev == "" {
		sev = strings.ToLower(strings.TrimSpace(f.Severity))
	}
	if sev != db.SeverityCritical && sev != db.SeverityHigh && sev != db.SeverityMedium && sev != db.SeverityLow &&
		!scannerVulnClasses[strings.ToLower(strings.TrimSpace(f.VulnClass))] {
		return
	}
	if f.VerificationStatus == db.VerificationVerified || f.VerificationStatus == db.VerificationFalsePositive {
		return
	}
	if pg.HasActiveFindingVerifyRun(findingID) {
		return
	}
	a, err := pg.GetAgentByKey(db.FindingVerifyAgentKey)
	if err != nil || a == nil || !a.Enabled {
		slog.Info(fmt.Sprintf("[verify] auto-verify skipped for finding %d: verifier agent unavailable (%v)", findingID, err))
		return
	}
	for _, key := range []string{"get_finding_verify_context", "record_finding_verification"} {
		t, err := pg.GetTool(key)
		if err != nil || t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			slog.Info(fmt.Sprintf("[verify] auto-verify skipped for finding %d: tool %s not bound (%v)", findingID, key, err))
			return
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		slog.Info(fmt.Sprintf("[verify] auto-verify skipped for finding %d: chat agent unavailable", findingID))
		return
	}
	if s.ctx.Err() != nil {
		return
	}
	run, conv, created, err := pg.CreateFindingVerifyRun(s.ctx, findingID, "auto-verify: queued at record time for "+sev+" finding")
	if err != nil {
		slog.Info(fmt.Sprintf("[verify] auto-verify queue failed for finding %d: %v", findingID, err))
		return
	}
	if created && conv != nil {
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, run.InitialMessage(), busyKey)
	}
}

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation.
func (s *Server) findingVerifyTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_verify_context", "Read the finding bound to this verification session, its scanner (trivy) facts from the task graph, and the current task constraints. No parameters; only the current session can be read.",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingVerifyRunForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("the current session is not associated with a verification record; start a verification from the finding details"), nil
				}
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f == nil {
					return actool.Errorf("finding not found"), nil
				}
				var constraints []db.Constraint
				if f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = task.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
				}
				return jsonResult(map[string]any{
					"verify_run": r,
					"finding": map[string]any{
						"id": f.ID, "name": f.Name, "vulnclass": f.VulnClass,
						"severity": f.Severity, "summary": f.Summary, "evidence": f.Evidence,
						"poe_level": f.PoELevel, "verification_status": f.VerificationStatus,
						"verification_note": f.VerificationNote, "counterevidence": f.Counterevidence,
					},
					"scanner_facts":       s.scannerFactsForFinding(f),
					"current_constraints": constraints,
				})
			}),
		wrTool("record_finding_verification", "Save the single verification verdict for the current session. verified is never written on your judgment alone: the server re-checks your quotes against bound proof traffic or scanner evidence and returns the receipt result. false_positive requires concrete counterevidence. blocked requires the blocking reason in summary.",
			objSchema(map[string]any{
				"verdict":         map[string]any{"type": "string", "enum": []string{"verified", "false_positive", "inconclusive", "blocked"}},
				"summary":         strParam("summary of this verification conclusion; for blocked, the blocking reason"),
				"evidence":        strParam("Markdown: actual re-checks performed (commands/files read), observations, and basis for the verdict"),
				"counterevidence": strParam("required for false_positive: concrete evidence the finding does not hold (guard present, version already fixed, test-only/unreachable code)"),
				"quotes":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "for verified: verbatim snippets (>=8 chars) personally re-observed this run"},
			}, "verdict", "summary"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict         string   `json:"verdict"`
					Summary         string   `json:"summary"`
					Evidence        string   `json:"evidence"`
					Counterevidence string   `json:"counterevidence"`
					Quotes          []string `json:"quotes"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				a.Summary = strings.TrimSpace(a.Summary)
				a.Evidence = strings.TrimSpace(a.Evidence)
				a.Counterevidence = strings.TrimSpace(a.Counterevidence)
				switch a.Verdict {
				case "verified", "false_positive", "inconclusive", "blocked":
				default:
					return actool.Errorf("verdict must be verified / false_positive / inconclusive / blocked"), nil
				}
				if a.Summary == "" {
					return actool.Errorf("summary must not be empty"), nil
				}
				if a.Verdict == "false_positive" && a.Counterevidence == "" {
					return actool.Errorf("false_positive verdict requires counterevidence"), nil
				}
				if a.Verdict == "blocked" && a.Summary == "" {
					return actool.Errorf("blocked verdict requires a blocking reason in summary"), nil
				}
				convID := intercept.ConvIDFromContext(ctx)
				r, err := s.m.pg.FindingVerifyRunForConversation(ctx, convID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("the current session is not associated with a verification record"), nil
				}
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil || f == nil {
					return actool.Errorf("finding not found"), nil
				}
				// Seal the staged verdict first: a refused second verdict must
				// never re-write verification_status.
				if err := s.m.pg.RecordFindingVerifyResult(ctx, convID, a.Verdict, a.Summary, a.Evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				poe := f.PoELevel
				status, note := "", ""
				switch a.Verdict {
				case "false_positive":
					status = db.VerificationFalsePositive
					note = trunc(a.Summary, 200)
					if err := s.m.pg.SetFindingCounterevidence(f.ID, a.Counterevidence); err != nil {
						return actool.Errorf(err.Error()), nil
					}
				case "verified":
					status, note = s.receiptForFinding(ctx, f, a.Quotes)
				case "inconclusive":
					status, note = db.VerificationNotAssessed, trunc(a.Summary, 200)
				case "blocked":
					status, note = db.VerificationBlocked, trunc(a.Summary, 200)
				}
				metrics.ObserveVerification(status)
				if err := s.m.pg.SetFindingVerification(f.ID, status, poe, note); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if status == db.VerificationVerified {
					s.continueAttackChain(f.ID)
				}
				if a.Verdict == "false_positive" && f.TaskID != nil {
					if _, err := s.m.pg.ExtractLessonsForTask(ctx, *f.TaskID); err != nil {
						slog.Info(fmt.Sprintf("[verify] lesson sync for finding %d: %v", f.ID, err))
					}
				}
				return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict, "verification": status, "note": note})
			}),
	}
}

// receiptForFinding runs the HTTP S1 receipt when the finding has bound proof
// traffic, otherwise the scanner receipt. Agent judgment alone never verifies.
func (s *Server) receiptForFinding(ctx context.Context, f *db.DBFinding, quotes []string) (status, note string) {
	if tr, err := s.m.pg.GetFindingTraffic(ctx, f.ID); err == nil && tr != nil {
		for _, b := range tr.Bindings {
			if b.Role == "proof" || b.Role == "verification" {
				return s.assessFindingVerification(ctx, f.ID, f.PoELevel, quotes)
			}
		}
	}
	return s.assessScannerFindingVerification(ctx, f.ID, quotes)
}

// seedFindingVerifier seeds the editable verifier agent atomically, without an
// automatic discovery trigger. Once seeded, user edits/deletion survive
// restarts; a pre-existing key is kept.
func (s *Server) seedFindingVerifier() error {
	for _, t := range s.findingVerifyTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingVerifyAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	const flag = "finding_verifier_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741011)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,'Finding Verifier','Independently re-checks a recorded finding''s evidence, seeks counterevidence, and records a verification verdict under server-side receipt rules.','assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingVerifyAgentKey).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'built-in default','system') RETURNING id`, id, agent.VerifierDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) finishVerify(id int64, status, reason string) {
	if err := s.m.pg.FinishFindingVerifyRun(id, status, reason); err != nil {
		slog.Info(fmt.Sprintf("[verify %d] finish: %v", id, err))
	}
}
