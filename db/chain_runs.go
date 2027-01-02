package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ChainStepState is the durable execution state of one chain step.
type ChainStepState struct {
	Index            int             `json:"index"`
	Action           string          `json:"action"`
	Class            string          `json:"class,omitempty"`
	FindingID        string          `json:"finding_id,omitempty"`
	Status           string          `json:"status"` // pending | verified | unverified | failed | skipped
	Probe            json.RawMessage `json:"probe,omitempty"`
	Evidence         string          `json:"evidence,omitempty"`
	CapabilityGained string          `json:"capability_gained,omitempty"`
	ProofArtifact    json.RawMessage `json:"proof_artifact,omitempty"`
	UpdatedAt        *time.Time      `json:"updated_at,omitempty"`
}

// ChainRun is one durable, resumable exploit-chain execution.
type ChainRun struct {
	ID            int64            `json:"id"`
	TaskID        int64            `json:"task_id"`
	ExplorationID int64            `json:"exploration_id"`
	ChainID       string           `json:"chain_id"`
	Name          string           `json:"name"`
	Summary       string           `json:"summary"`
	Severity      string           `json:"severity"`
	Status        string           `json:"status"`
	CurrentStep   int              `json:"current_step"`
	Steps         []ChainStepState `json:"steps"`
	CreatedAt     time.Time        `json:"created_at"`
	UpdatedAt     time.Time        `json:"updated_at"`
	FinishedAt    *time.Time       `json:"finished_at,omitempty"`
}

func scanChainRun(sc interface{ Scan(...any) error }) (*ChainRun, error) {
	var r ChainRun
	var steps []byte
	var finished sql.NullTime
	if err := sc.Scan(&r.ID, &r.TaskID, &r.ExplorationID, &r.ChainID, &r.Name, &r.Summary, &r.Severity,
		&r.Status, &r.CurrentStep, &steps, &r.CreatedAt, &r.UpdatedAt, &finished); err != nil {
		return nil, err
	}
	if len(steps) == 0 {
		steps = []byte("[]")
	}
	if err := json.Unmarshal(steps, &r.Steps); err != nil {
		return nil, fmt.Errorf("decode chain run steps: %w", err)
	}
	if finished.Valid {
		t := finished.Time
		r.FinishedAt = &t
	}
	return &r, nil
}

// CreateChainRun persists one planned chain and its ordered steps.
func (d *DB) CreateChainRun(taskID int64, chainID, name, summary, severity string, steps []ChainStepState) (*ChainRun, error) {
	if taskID <= 0 {
		return nil, errors.New("task id is required")
	}
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, sql.ErrNoRows
		}
		return nil, err
	}
	clean := make([]ChainStepState, len(steps))
	for i, s := range steps {
		if s.Index <= 0 {
			s.Index = i + 1
		}
		if s.Status == "" {
			s.Status = "pending"
		}
		if s.Action == "" {
			s.Action = fmt.Sprintf("step %d", i+1)
		}
		clean[i] = s
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return nil, err
	}
	if chainID == "" {
		chainID = fmt.Sprintf("chain-%d", time.Now().UnixNano())
	}
	return scanChainRun(d.QueryRow(`INSERT INTO chain_runs(task_id, exploration_id, chain_id, name, summary, severity, steps)
		VALUES($1,$2,$3,$4,$5,$6,$7)
		RETURNING id, task_id, exploration_id, chain_id, name, summary, severity, status, current_step, steps, created_at, updated_at, finished_at`,
		taskID, expID, chainID, name, summary, severity, raw))
}

const chainRunCols = `id, task_id, exploration_id, chain_id, name, summary, severity, status, current_step, steps, created_at, updated_at, finished_at`

func (d *DB) GetChainRun(id int64) (*ChainRun, error) {
	r, err := scanChainRun(d.QueryRow(`SELECT `+chainRunCols+` FROM chain_runs WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

func (d *DB) ListChainRuns(taskID int64, limit int) ([]*ChainRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`SELECT `+chainRunCols+` FROM chain_runs WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ChainRun{}
	for rows.Next() {
		r, err := scanChainRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ChainRunTransition applies start/pause/resume/cancel/replay transitions.
func (d *DB) ChainRunTransition(id int64, action string) (*ChainRun, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	r, err := scanChainRun(tx.QueryRow(`SELECT `+chainRunCols+` FROM chain_runs WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	switch action {
	case "start":
		if r.Status != "planned" && r.Status != "paused" {
			return nil, fmt.Errorf("cannot start chain run in status %q", r.Status)
		}
		r.Status = "running"
	case "pause":
		if r.Status != "running" {
			return nil, fmt.Errorf("cannot pause chain run in status %q", r.Status)
		}
		r.Status = "paused"
	case "resume":
		if r.Status != "paused" {
			return nil, fmt.Errorf("cannot resume chain run in status %q", r.Status)
		}
		r.Status = "running"
	case "cancel":
		if r.Status == "verified" || r.Status == "cancelled" || r.Status == "failed" {
			return nil, fmt.Errorf("cannot cancel chain run in status %q", r.Status)
		}
		r.Status = "cancelled"
		r.FinishedAt = timePtr(time.Now())
	case "replay":
		for i := range r.Steps {
			r.Steps[i].Status = "pending"
			r.Steps[i].Evidence = ""
			r.Steps[i].CapabilityGained = ""
			r.Steps[i].ProofArtifact = nil
			r.Steps[i].UpdatedAt = nil
		}
		r.Status = "running"
		r.CurrentStep = 0
		r.FinishedAt = nil
	default:
		return nil, fmt.Errorf("unknown action %q", action)
	}
	raw, _ := json.Marshal(r.Steps)
	var finished any
	if r.FinishedAt != nil {
		finished = *r.FinishedAt
	}
	updated, err := scanChainRun(tx.QueryRow(`UPDATE chain_runs SET status=$2, current_step=$3, steps=$4, finished_at=$5, updated_at=now()
		WHERE id=$1 RETURNING `+chainRunCols, id, r.Status, r.CurrentStep, raw, finished))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

// ChainStepAdvance records one step result. Steps must be advanced in order
// (step_index is zero-based and must equal current_step). The chain completes
// as verified when every step verified, or failed when any step failed; an
// unverified step leaves the chain running for retry.
func (d *DB) ChainStepAdvance(id int64, stepIndex int, status, evidence, capabilityGained string, proofArtifact json.RawMessage) (*ChainRun, error) {
	switch status {
	case "verified", "unverified", "failed", "skipped":
	default:
		return nil, errors.New("status must be verified, unverified, failed or skipped")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	r, err := scanChainRun(tx.QueryRow(`SELECT `+chainRunCols+` FROM chain_runs WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if r.Status != "running" {
		return nil, fmt.Errorf("cannot advance chain run in status %q", r.Status)
	}
	if stepIndex < 0 || stepIndex >= len(r.Steps) {
		return nil, fmt.Errorf("step_index %d out of range", stepIndex)
	}
	if stepIndex != r.CurrentStep {
		return nil, fmt.Errorf("step_index %d is out of order (current_step=%d)", stepIndex, r.CurrentStep)
	}
	now := time.Now()
	st := &r.Steps[stepIndex]
	st.Status = status
	st.Evidence = evidence
	if capabilityGained != "" {
		st.CapabilityGained = capabilityGained
	}
	if len(proofArtifact) > 0 && string(proofArtifact) != "null" {
		st.ProofArtifact = proofArtifact
	}
	st.UpdatedAt = &now
	r.CurrentStep = stepIndex + 1
	if status == "failed" {
		r.Status = "failed"
		r.FinishedAt = &now
	} else if r.CurrentStep >= len(r.Steps) {
		allVerified := true
		for _, s := range r.Steps {
			if s.Status != "verified" && s.Status != "skipped" {
				allVerified = false
				break
			}
		}
		if allVerified {
			r.Status = "verified"
		} else {
			r.CurrentStep-- // leave the last unverified step for retry
		}
		r.FinishedAt = &now
	}
	raw, _ := json.Marshal(r.Steps)
	var finished any
	if r.FinishedAt != nil {
		finished = *r.FinishedAt
	}
	updated, err := scanChainRun(tx.QueryRow(`UPDATE chain_runs SET status=$2, current_step=$3, steps=$4, finished_at=$5, updated_at=now()
		WHERE id=$1 RETURNING `+chainRunCols, id, r.Status, r.CurrentStep, raw, finished))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

func timePtr(t time.Time) *time.Time { return &t }
