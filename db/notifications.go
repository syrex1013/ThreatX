package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PendingOperatorInput is one unanswered ask_operator (or loop-handoff) request
// on a paused intent. The operator replies through the worker-message path.
type PendingOperatorInput struct {
	TaskID           int64
	TaskName         string
	IntentID         int64
	PromptActivityID int64
	Question         string
	CreatedAt        time.Time
	Read             bool
}

// OperatorQuestion extracts the operator-facing question from an activity.
func OperatorQuestion(summary string, metadata json.RawMessage) string {
	var meta struct {
		OperatorPrompt *struct {
			Question string `json:"question"`
		} `json:"operator_prompt"`
	}
	if len(metadata) > 0 && json.Unmarshal(metadata, &meta) == nil && meta.OperatorPrompt != nil {
		if q := strings.TrimSpace(meta.OperatorPrompt.Question); q != "" {
			return q
		}
	}
	s := strings.TrimSpace(summary)
	s = strings.TrimPrefix(s, "OPERATOR INPUT REQUESTED:")
	s = strings.TrimSpace(s)
	if i := strings.Index(s, " (this intent is pausing"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s
}

// ListPendingOperatorInputs returns paused intents whose latest operator prompt
// has no later human reply. User-paused intents without a prompt are omitted.
func (d *DB) ListPendingOperatorInputs() ([]PendingOperatorInput, error) {
	rows, err := d.Query(`
SELECT t.id,
       COALESCE(NULLIF(t.name, ''), t.description),
       n.id,
       a.id,
       COALESCE(a.summary, ''),
       a.metadata,
       a.created_at,
       (orr.prompt_activity_id IS NOT NULL) AS read
FROM tasks t
JOIN exploration_nodes n ON n.exploration_id = t.exploration_id
JOIN LATERAL (
  SELECT id, summary, metadata, created_at
  FROM activity
  WHERE exploration_id = n.exploration_id
    AND node_id = n.id
    AND (
      metadata ? 'operator_prompt'
      OR COALESCE(summary, '') LIKE 'OPERATOR INPUT REQUESTED:%'
    )
  ORDER BY id DESC
  LIMIT 1
) a ON true
LEFT JOIN operator_notification_reads orr ON orr.prompt_activity_id = a.id
WHERE t.archived_at IS NULL
  AND n.kind = 'intent'
  AND n.state = 'paused'
  AND NOT EXISTS (
    SELECT 1 FROM activity r
    WHERE r.exploration_id = n.exploration_id
      AND r.node_id = n.id
      AND r.id > a.id
      AND r.kind = 'user'
      AND NOT (r.metadata ? 'operator_prompt')
  )
ORDER BY a.created_at DESC, n.id DESC
LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PendingOperatorInput, 0)
	for rows.Next() {
		var item PendingOperatorInput
		var summary string
		var metadata []byte
		if err := rows.Scan(&item.TaskID, &item.TaskName, &item.IntentID, &item.PromptActivityID, &summary, &metadata, &item.CreatedAt, &item.Read); err != nil {
			return nil, err
		}
		item.Question = OperatorQuestion(summary, metadata)
		out = append(out, item)
	}
	return out, rows.Err()
}

// MarkOperatorNotificationsRead records that the operator saw the current
// prompt for each notification id (operator:task_id:intent_id).
func (d *DB) MarkOperatorNotificationsRead(ids []string) (int, error) {
	marked := 0
	for _, id := range ids {
		var taskID, intentID int64
		if _, err := fmt.Sscanf(id, "operator:%d:%d", &taskID, &intentID); err != nil || taskID <= 0 || intentID <= 0 {
			continue
		}
		var promptID int64
		err := d.QueryRow(`
SELECT a.id
FROM tasks t
JOIN exploration_nodes n ON n.exploration_id = t.exploration_id AND n.id = $2
JOIN LATERAL (
  SELECT id
  FROM activity
  WHERE exploration_id = n.exploration_id
    AND node_id = n.id
    AND (
      metadata ? 'operator_prompt'
      OR COALESCE(summary, '') LIKE 'OPERATOR INPUT REQUESTED:%'
    )
  ORDER BY id DESC
  LIMIT 1
) a ON true
WHERE t.id = $1
  AND t.archived_at IS NULL
  AND n.kind = 'intent'
`, taskID, intentID).Scan(&promptID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return marked, err
		}
		res, err := d.Exec(
			`INSERT INTO operator_notification_reads (prompt_activity_id) VALUES ($1) ON CONFLICT DO NOTHING`,
			promptID,
		)
		if err != nil {
			return marked, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			marked++
		}
	}
	return marked, nil
}

// MarkAllOperatorNotificationsRead marks every currently pending prompt as read.
func (d *DB) MarkAllOperatorNotificationsRead() (int, error) {
	res, err := d.Exec(`
INSERT INTO operator_notification_reads (prompt_activity_id)
SELECT a.id
FROM tasks t
JOIN exploration_nodes n ON n.exploration_id = t.exploration_id
JOIN LATERAL (
  SELECT id
  FROM activity
  WHERE exploration_id = n.exploration_id
    AND node_id = n.id
    AND (
      metadata ? 'operator_prompt'
      OR COALESCE(summary, '') LIKE 'OPERATOR INPUT REQUESTED:%'
    )
  ORDER BY id DESC
  LIMIT 1
) a ON true
LEFT JOIN operator_notification_reads orr ON orr.prompt_activity_id = a.id
WHERE t.archived_at IS NULL
  AND n.kind = 'intent'
  AND n.state = 'paused'
  AND NOT EXISTS (
    SELECT 1 FROM activity r
    WHERE r.exploration_id = n.exploration_id
      AND r.node_id = n.id
      AND r.id > a.id
      AND r.kind = 'user'
      AND NOT (r.metadata ? 'operator_prompt')
  )
  AND orr.prompt_activity_id IS NULL`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
