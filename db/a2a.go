package db

import (
	"database/sql"
	"time"
)

// A2ATaskRecord maps one A2A task id to the threatx task executing it.
type A2ATaskRecord struct {
	A2AID         string
	ThreatXTaskID string
	ContextID     string
	Prompt        string
	Canceled      bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

const a2aTaskCols = `a2a_id, threatx_task_id, context_id, prompt, canceled_at IS NOT NULL, created_at, updated_at`

func scanA2ATask(sc interface{ Scan(...any) error }) (*A2ATaskRecord, error) {
	var r A2ATaskRecord
	err := sc.Scan(&r.A2AID, &r.ThreatXTaskID, &r.ContextID, &r.Prompt, &r.Canceled, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// InsertA2ATask records a new A2A → threatx task mapping.
func (d *DB) InsertA2ATask(r A2ATaskRecord) error {
	_, err := d.Exec(`INSERT INTO a2a_tasks(a2a_id, threatx_task_id, context_id, prompt) VALUES($1,$2,$3,$4)`,
		r.A2AID, r.ThreatXTaskID, r.ContextID, r.Prompt)
	return err
}

// GetA2ATask returns the mapping for an A2A task id, or (nil, nil) when absent.
func (d *DB) GetA2ATask(a2aID string) (*A2ATaskRecord, error) {
	r, err := scanA2ATask(d.QueryRow(`SELECT `+a2aTaskCols+` FROM a2a_tasks WHERE a2a_id=$1`, a2aID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// ListA2ATasks returns recent mappings, newest first. Empty contextID lists all.
func (d *DB) ListA2ATasks(contextID string, limit int) ([]*A2ATaskRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`SELECT `+a2aTaskCols+` FROM a2a_tasks
WHERE ($1='' OR context_id=$1) ORDER BY created_at DESC, a2a_id DESC LIMIT $2`, contextID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*A2ATaskRecord
	for rows.Next() {
		r, err := scanA2ATask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// MarkA2ATaskCanceled stamps the cancel time (idempotent).
func (d *DB) MarkA2ATaskCanceled(a2aID string) error {
	_, err := d.Exec(`UPDATE a2a_tasks SET canceled_at=COALESCE(canceled_at, now()) WHERE a2a_id=$1`, a2aID)
	return err
}
