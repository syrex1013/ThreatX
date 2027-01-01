package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/memory"
)

const sessionCheckpointCategory = "session_checkpoint"

// ExtractSessionCheckpoint builds a deterministic summary from a Norma transcript
// (tool calls + short conclusions) before the session is wiped.
func ExtractSessionCheckpoint(tx *transcript.Store, sessionID string) string {
	if tx == nil || strings.TrimSpace(sessionID) == "" {
		return ""
	}
	recs, err := tx.Load(tx.MainPath(sessionID))
	if err != nil || len(recs) == 0 {
		return ""
	}
	var b strings.Builder
	lines := 0
	const maxLines = 48
	for _, rec := range recs {
		if rec.Type != "message" || rec.Message == nil {
			continue
		}
		msg := *rec.Message
		switch msg.Role {
		case llm.RoleAssistant:
			for _, block := range msg.Content {
				switch block.Type {
				case llm.BlockToolUse:
					if lines >= maxLines {
						continue
					}
					summary := clipSkillDesc(string(block.Input))
					if summary == "" {
						summary = block.Name
					}
					fmt.Fprintf(&b, "- tool %s: %s\n", block.Name, summary)
					lines++
				case llm.BlockText:
					text := strings.TrimSpace(block.Text)
					if text != "" && lines < maxLines {
						fmt.Fprintf(&b, "- note: %s\n", clipSkillDesc(text))
						lines++
					}
				}
			}
		case llm.RoleUser:
			for _, block := range msg.Content {
				if block.Type != llm.BlockToolResult {
					continue
				}
				if lines >= maxLines {
					break
				}
				out := clipSkillDesc(block.Text)
				if out == "" {
					continue
				}
				name := block.Name
				if name == "" {
					name = "result"
				}
				fmt.Fprintf(&b, "- result %s: %s\n", name, out)
				lines++
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func priorAttemptCheckpointTitle(intentID int64) string {
	return fmt.Sprintf("intent #%d pre-reset checkpoint", intentID)
}

func plannerCheckpointTitle(explorationID int64) string {
	return fmt.Sprintf("planner exp%d pre-reset checkpoint", explorationID)
}

// persistSessionCheckpoint stores a checkpoint in durable memory (best-effort).
func persistSessionCheckpoint(ctx context.Context, pg *db.DB, explorationID int64, title, body string) {
	if pg == nil || strings.TrimSpace(body) == "" {
		return
	}
	mem := memory.New(pg).Scope(explorationID)
	_, _, _ = mem.Remember(ctx, memory.Entry{
		Kind:     memory.KindEpisodic,
		Category: sessionCheckpointCategory,
		Title:    title,
		Content:  body,
		TTL:      7 * 24 * time.Hour,
	})
}

// PriorAttemptCheckpointBlock returns prompt XML for a stored pre-reset checkpoint.
func PriorAttemptCheckpointBlock(ctx context.Context, ts *db.ExplorationStore, intentID int64) string {
	if ts == nil || intentID <= 0 {
		return ""
	}
	mem := memory.New(ts.DB()).Scope(ts.ID())
	body, err := mem.ContentByTitle(ctx, sessionCheckpointCategory, priorAttemptCheckpointTitle(intentID))
	if err != nil || strings.TrimSpace(body) == "" {
		return ""
	}
	body = strings.TrimSpace(body)
	return "\n\n<prior_attempt_checkpoint>\n" + body +
		"\n\nDo NOT re-run commands or probes listed in prior_attempt_checkpoint; continue from where the previous session stopped.\n</prior_attempt_checkpoint>"
}

// PlannerPriorAttemptCheckpointBlock is the planner analogue of PriorAttemptCheckpointBlock.
func PlannerPriorAttemptCheckpointBlock(ctx context.Context, explorationID int64, pg *db.DB) string {
	if pg == nil || explorationID <= 0 {
		return ""
	}
	mem := memory.New(pg).Scope(explorationID)
	body, err := mem.ContentByTitle(ctx, sessionCheckpointCategory, plannerCheckpointTitle(explorationID))
	if err != nil || strings.TrimSpace(body) == "" {
		return ""
	}
	body = strings.TrimSpace(body)
	return "\n\n<prior_attempt_checkpoint>\n" + body +
		"\n\nDo NOT repeat planner actions already captured above; continue from where the previous session stopped.\n</prior_attempt_checkpoint>"
}

// CheckpointAndResetAgentSession extracts a checkpoint, persists it, then resets.
func CheckpointAndResetAgentSession(ctx context.Context, tx *transcript.Store, workDir, sessionID, checkpointTitle string, pg *db.DB, explorationID int64) error {
	if checkpointTitle != "" {
		if body := ExtractSessionCheckpoint(tx, sessionID); body != "" {
			persistSessionCheckpoint(ctx, pg, explorationID, checkpointTitle, body)
		}
	}
	return ResetAgentSession(tx, workDir, sessionID)
}

// CheckpointAndResetIntentSession checkpoints then clears one worker intent session.
func (w *Worker) CheckpointAndResetIntentSession(ctx context.Context, pg *db.DB, explorationID, intentID int64) error {
	sid := WorkerSessionID(explorationID, intentID)
	return CheckpointAndResetAgentSession(ctx, w.tx, w.workDir, sid, priorAttemptCheckpointTitle(intentID), pg, explorationID)
}

// CheckpointAndResetSession checkpoints then clears the planner session.
func (p *Planner) CheckpointAndResetSession(ctx context.Context, pg *db.DB, explorationID int64) error {
	sid := fmt.Sprintf("exp%d-planner", explorationID)
	return CheckpointAndResetAgentSession(ctx, p.tx, p.workDir, sid, plannerCheckpointTitle(explorationID), pg, explorationID)
}
