package agent

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/transcript"
)

// ResetAgentSession discards the persisted conversation (transcript) and the
// matching noa compression state for one session, so the next run starts from
// an empty context. Used when a session's protected history no longer fits the
// context window (ErrNoaBudget) or a run ended without doing anything: the
// refusal repeats on the same history, only a fresh session moves forward.
func ResetAgentSession(tx *transcript.Store, workDir, sessionID string) error {
	if tx != nil {
		if err := tx.Reset(sessionID); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(filepath.Join(workDir, "noa", sessionID)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// ResetIntentSession resets the conversation state of one worker intent.
func (w *Worker) ResetIntentSession(explorationID, intentID int64) error {
	return ResetAgentSession(w.tx, w.workDir, WorkerSessionID(explorationID, intentID))
}

// ResetSession resets the planner conversation state of one exploration.
func (p *Planner) ResetSession(explorationID int64) error {
	return ResetAgentSession(p.tx, p.workDir, fmt.Sprintf("exp%d-planner", explorationID))
}

// resumeSession reloads the persisted conversation of session id into s. Norma's
// transcript.Store.Load treats a missing file as a fresh session (no records, no
// error); any other failure, such as a corrupt line or an unreadable path, is
// returned so the caller stops before the first model or tool call instead of
// appending a new conversation to the damaged file.
func resumeSession(s *agentcore.Session, id string) error {
	if err := s.Resume(id); err != nil {
		return fmt.Errorf("restore Norma session %q: %w", id, err)
	}
	return nil
}
