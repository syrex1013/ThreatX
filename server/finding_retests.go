package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/intercept"
)

// onFindingRecorded is the wired FindingRecordedHook: auto-retest queueing
// plus the optional A2A verifier pass.
func (s *Server) onFindingRecorded(findingID int64, severity string) {
	s.autoRetestRecordedFinding(findingID, severity)
	s.a2aVerifyRecordedFinding(findingID, severity)
	s.autoVerifyRecordedFinding(findingID, severity)
	if s.m != nil && s.m.pg != nil {
		_, _ = s.m.pg.RecordFindingIndicators(findingID)
	}
}

// a2aVerifyRecordedFinding asks the configured external verifier agent
// (THREATX_A2A_VERIFIER_URL) to confirm or refute a critical/high finding. The
// verdict lands as an inferred a2a-sourced fact in the finding's task graph;
// a REFUTED verdict marks a not-yet-verified finding false_positive with the
// reason. Unset URL = no-op.
func (s *Server) a2aVerifyRecordedFinding(findingID int64, severity string) {
	verifierURL := strings.TrimSpace(os.Getenv("THREATX_A2A_VERIFIER_URL"))
	if verifierURL == "" {
		return
	}
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev != db.SeverityCritical && sev != db.SeverityHigh {
		return
	}
	pg := s.m.PG()
	if pg == nil {
		return
	}
	f, err := pg.GetFinding(findingID)
	if err != nil || f == nil {
		log.Printf("[a2a-verify] finding %d read failed: %v", findingID, err)
		return
	}
	msg := fmt.Sprintf("Verify vulnerability finding #%d [%s/%s] %s.\nSummary: %s\nEvidence: %s\nReply with exactly one verdict line first: CONFIRMED, REFUTED or INCONCLUSIVE, followed by one sentence of reasoning. Do not add new findings.",
		findingID, f.VulnClass, f.Severity, f.Name, f.Summary, f.Evidence)
	ctx, cancel := context.WithTimeout(s.ctx, 180*time.Second)
	defer cancel()
	res, err := s.a2aSendHook(ctx, agent.A2ASendInput{URL: verifierURL, Message: msg, Wait: true})
	if err != nil {
		log.Printf("[a2a-verify] verifier call failed for finding %d: %v", findingID, err)
		return
	}
	upper := strings.ToUpper(res.Summary)
	verdict := "INCONCLUSIVE"
	switch {
	case strings.Contains(upper, "REFUTED"):
		verdict = "REFUTED"
	case strings.Contains(upper, "CONFIRMED"):
		verdict = "CONFIRMED"
	}
	host := verifierURL
	if u, uerr := url.Parse(verifierURL); uerr == nil && u.Host != "" {
		host = u.Host
	}
	note := fmt.Sprintf("a2a verifier (%s): %s — %s", host, verdict, trunc(res.Summary, 300))
	if f.TaskID != nil {
		if task, terr := pg.GetTask(*f.TaskID); terr == nil && task != nil && task.ExplorationID > 0 {
			_, _ = pg.Exploration(task.ExplorationID).AddNode(db.KindFact, map[string]any{
				"summary":    fmt.Sprintf("A2A verifier verdict for finding #%d: %s", findingID, note),
				"source":     "a2a",
				"confidence": "inferred",
			}, 0, "confirmed", "a2a-verifier", nil)
		}
	}
	if verdict == "REFUTED" && f.VerificationStatus != db.VerificationVerified {
		if err := pg.SetFindingVerification(findingID, db.VerificationFalsePositive, f.PoELevel, note); err != nil {
			log.Printf("[a2a-verify] downgrade failed for finding %d: %v", findingID, err)
		}
	}
}

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingRetests(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	items, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "retest notes are limited to 4000 characters")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil || !a.Enabled {
		writeErr(w, 409, "the vulnerability retest agent does not exist or is not enabled; configure retester under Agent management")
		return
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			writeErr(w, 409, "enable and bind the tool for the retest agent: "+key)
			return
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "server is shutting down")
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, req.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "finding not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, retest.InitialMessage(), busyKey)
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
	}
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

// autoRetestRecordedFinding queues a retest run for critical/high findings at
// record time, so verification does not depend on a human opening the finding.
// Same gating as the manual handler; every failure is logged and swallowed —
// the finding is already persisted.
func (s *Server) autoRetestRecordedFinding(findingID int64, severity string) {
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev != db.SeverityCritical && sev != db.SeverityHigh {
		return
	}
	pg := s.m.PG()
	if pg == nil {
		return
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil || a == nil || !a.Enabled {
		log.Printf("[retest] auto-retest skipped for finding %d: retest agent unavailable (%v)", findingID, err)
		return
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil || t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			log.Printf("[retest] auto-retest skipped for finding %d: tool %s not bound (%v)", findingID, key, err)
			return
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		log.Printf("[retest] auto-retest skipped for finding %d: chat agent unavailable", findingID)
		return
	}
	if s.ctx.Err() != nil {
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(s.ctx, findingID, "auto-retest: queued at record time for "+sev+" finding")
	if err != nil {
		log.Printf("[retest] auto-retest queue failed for finding %d: %v", findingID, err)
		return
	}
	if created && conv != nil {
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, retest.InitialMessage(), busyKey)
	}
}

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation.
func (s *Server) findingRetestTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_retest_context", "Read the vulnerability evidence snapshot, retest status, supplementary notes, and current task constraints associated with the current retest session. No parameters; only the current session can be read.",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("the current session is not associated with a retest record; start a retest from the finding details"), nil
				}
				var constraints []db.Constraint
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = task.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
				}
				return jsonResult(map[string]any{"retest": r, "current_constraints": constraints})
			}),
		wrTool("record_finding_retest_result", "Save the single conclusion for the current retest session; the original vulnerability evidence and report stay unchanged. When the session ends successfully with a fixed verdict, the system automatically sets the vulnerability status to Fixed; other verdicts keep the original status. Evidence from this actual check is required; when it cannot be confirmed, state the blocking reason.",
			objSchema(map[string]any{
				"verdict":  map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive"}},
				"summary":  strParam("summary of this retest conclusion"),
				"evidence": strParam("Markdown: actual steps, observations, comparisons, and basis for the conclusion of this run; if unconfirmable, list what was checked and the blocking reason"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict  string `json:"verdict"`
					Summary  string `json:"summary"`
					Evidence string `json:"evidence"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := s.m.pg.RecordFindingRetestResult(ctx, intercept.ConvIDFromContext(ctx), a.Verdict, a.Summary, a.Evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict})
			}),
	}
}

// Seed the editable agent atomically, without an automatic discovery trigger.
// Once seeded, user edits/deletion survive restarts; a pre-existing key is kept.
func (s *Server) seedFindingRetester() error {
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	const flag = "finding_retester_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock this migration, including concurrent server initialization.
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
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
	VALUES ($1,'Vulnerability Retest','Started manually from finding details; reads the original evidence and saves an independent retest conclusion.','assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'built-in default','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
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

func (s *Server) finishRetest(id int64, status, reason string) {
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		// Surface failure to the conversation runner rather than inventing a result.
		log.Printf("[retest %d] finish: %v", id, err)
		return
	}
	// A completed reproduced retest is an independent verification that upgrades
	// verification_status inside FinishFindingRetest's own transaction, so the
	// chain hook runs after that commit and re-reads the stored state.
	if status != "completed" {
		return
	}
	findingID, err := s.m.pg.FindingIDForRetest(id)
	if err != nil {
		log.Printf("[retest %d] resolve finding: %v", id, err)
		return
	}
	s.continueAttackChain(findingID)
	go s.recordCompletedRetest(findingID, id)
}
