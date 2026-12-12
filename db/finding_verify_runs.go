package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const FindingVerifyAgentKey = "verifier"

var ErrVerifyNotRunning = errors.New("this verify run has ended or has not started; please start a new verification from the finding details")

type FindingVerifyRun struct {
	ID             int64      `json:"id"`
	FindingID      int64      `json:"finding_id"`
	ConversationID int64      `json:"conversation_id"`
	Status         string     `json:"status"`
	Verdict        string     `json:"verdict"`
	Notes          string     `json:"notes"`
	Summary        string     `json:"summary"`
	Evidence       string     `json:"evidence"`
	Error          string     `json:"error"`
	CreatedAt      time.Time  `json:"created_at"`
	StartedAt      *time.Time `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at"`
}

const verifyRunCols = `id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, created_at, started_at, finished_at`

func scanVerifyRun(row interface{ Scan(...any) error }) (*FindingVerifyRun, error) {
	r := &FindingVerifyRun{}
	err := row.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Notes,
		&r.Summary, &r.Evidence, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// CreateFindingVerifyRun atomically creates its conversation and first message.
// A finding row lock deduplicates simultaneous launches; an existing active
// run is returned without dispatching.
func (d *DB) CreateFindingVerifyRun(ctx context.Context, findingID int64, notes string) (*FindingVerifyRun, *Conversation, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback()
	var title string
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized')
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title)
	if err != nil {
		return nil, nil, false, err
	}
	r, err := scanVerifyRun(tx.QueryRowContext(ctx, `SELECT `+verifyRunCols+` FROM finding_verify_runs WHERE finding_id=$1 AND status IN ('pending','running') ORDER BY id DESC LIMIT 1`, findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if r != nil {
		return r, nil, false, nil
	}
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,target_gate) VALUES ($1,$2,
	COALESCE((SELECT t.target_gate FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$3), false)) RETURNING `+convCols,
		FindingVerifyAgentKey, fmt.Sprintf("Verify #%d · %s", findingID, title), findingID))
	if err != nil {
		return nil, nil, false, err
	}
	r, err = scanVerifyRun(tx.QueryRowContext(ctx, `INSERT INTO finding_verify_runs(finding_id,conversation_id,notes) VALUES ($1,$2,$3) RETURNING `+verifyRunCols,
		findingID, c.ID, strings.TrimSpace(notes)))
	if err != nil {
		return nil, nil, false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingVerifyAgentKey, fmt.Sprintf("Please verify vulnerability #%d", findingID), r.InitialMessage())
	if err != nil {
		return nil, nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	return r, &c, true, nil
}

func (r *FindingVerifyRun) InitialMessage() string {
	msg := fmt.Sprintf("Please verify vulnerability #%d. First call get_finding_verify_context to read the finding, scanner evidence and constraints associated with this conversation, then independently re-check it, and finally call record_finding_verification to save the conclusion.", r.FindingID)
	if r.Notes != "" {
		msg += "\n\nAdditional notes for this verification:\n" + r.Notes
	}
	return msg
}

func (d *DB) ListFindingVerifyRuns(findingID int64) ([]*FindingVerifyRun, error) {
	rows, err := d.Query(`SELECT `+verifyRunCols+` FROM finding_verify_runs WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingVerifyRun{}
	for rows.Next() {
		r, err := scanVerifyRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) FindingVerifyRunForConversation(ctx context.Context, conversationID int64) (*FindingVerifyRun, error) {
	return scanVerifyRun(d.QueryRowContext(ctx, `SELECT `+verifyRunCols+` FROM finding_verify_runs WHERE conversation_id=$1 ORDER BY id DESC LIMIT 1`, conversationID))
}

func (d *DB) HasActiveFindingVerifyRun(findingID int64) bool {
	var ok bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM finding_verify_runs WHERE finding_id=$1 AND status IN ('pending','running'))`, findingID).Scan(&ok)
	if err != nil {
		return false
	}
	return ok
}

// FailPendingFindingVerifyRunForConversation seals an unfinished verify run when
// the runner could not load it; conversation ID is the only handle.
func (d *DB) FailPendingFindingVerifyRunForConversation(conversationID int64, reason string) error {
	_, err := d.Exec(`UPDATE finding_verify_runs SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running')`, conversationID, reason)
	return err
}

func (d *DB) StartFindingVerifyRun(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_verify_runs SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordFindingVerifyResult never accepts a finding ID: ownership comes from
// the runtime conversation. Identical retries are safe; a second verdict is refused.
func (d *DB) RecordFindingVerifyResult(ctx context.Context, conversationID int64, verdict, summary, evidence string) error {
	switch verdict {
	case "verified", "false_positive", "inconclusive", "blocked":
	default:
		return errors.New("verdict must be verified / false_positive / inconclusive / blocked")
	}
	summary, evidence = strings.TrimSpace(summary), strings.TrimSpace(evidence)
	if summary == "" {
		return errors.New("summary must not be empty; describe the actual checks and, when blocked, the blocking reason")
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("verify conclusion is too long (summary ≤ 16KB, evidence ≤ 128KB)")
	}
	res, err := d.ExecContext(ctx, `UPDATE finding_verify_runs SET verdict=$2,summary=$3,evidence=$4
	WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))`, conversationID, verdict, summary, evidence)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrVerifyNotRunning
	}
	return nil
}

// FinishFindingVerifyRun seals the run. It does NOT change finding triage or
// verification_status; that write happens in the server tool handler under receipt.
func (d *DB) FinishFindingVerifyRun(id int64, status, reason string) error {
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal verify status")
	}
	_, err := d.Exec(`UPDATE finding_verify_runs SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent did not save the verification conclusion; please review the conversation and verify again' ELSE $3 END,
	finished_at=now() WHERE id=$1 AND status IN ('pending','running')`, id, status, reason)
	return err
}

func (d *DB) RecoverFindingVerifyRuns() error {
	_, err := d.Exec(`UPDATE finding_verify_runs SET status='stopped', error='Server restarted; the verification was interrupted, please start it again', finished_at=now() WHERE status IN ('pending','running')`)
	return err
}
