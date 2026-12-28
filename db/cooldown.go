package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TargetCooldown is one persisted cooldown row.
type TargetCooldown struct {
	TaskID     int64  `json:"task_id"`
	Target     string `json:"target"`
	Kind       string `json:"kind"`
	UntilAt    string `json:"until_at"`
	Reason     string `json:"reason"`
	Failures   int    `json:"consecutive_failures"`
}

// SetTargetCooldown records or refreshes a task/target cooldown.
func (s *AssetStore) SetTargetCooldown(taskID int64, target, kind string, until time.Time, reason string, consecutive int) error {
	if taskID <= 0 || strings.TrimSpace(target) == "" {
		return fmt.Errorf("cooldown: task and target are required")
	}
	_, err := s.db.Exec(`INSERT INTO target_cooldowns(task_id, target, kind, until_at, reason, consecutive_failures, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,now())
		ON CONFLICT (task_id, target, kind) DO UPDATE SET until_at=EXCLUDED.until_at, reason=EXCLUDED.reason,
		  consecutive_failures=EXCLUDED.consecutive_failures, updated_at=now()`,
		taskID, target, kind, until, reason, consecutive)
	return err
}

// ActiveTargetCooldown returns the active cooldown for one target, if any.
func (s *AssetStore) ActiveTargetCooldown(taskID int64, target string, now time.Time) (*TargetCooldown, error) {
	c := &TargetCooldown{}
	err := s.db.QueryRow(`SELECT task_id, target, kind, until_at::text, reason, consecutive_failures
		FROM target_cooldowns WHERE task_id=$1 AND target=$2 AND until_at > $3
		ORDER BY until_at DESC LIMIT 1`, taskID, target, now).
		Scan(&c.TaskID, &c.Target, &c.Kind, &c.UntilAt, &c.Reason, &c.Failures)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// ClearTargetCooldown removes one cooldown row.
func (s *AssetStore) ClearTargetCooldown(taskID int64, target, kind string) error {
	_, err := s.db.Exec(`DELETE FROM target_cooldowns WHERE task_id=$1 AND target=$2 AND kind=$3`, taskID, target, kind)
	return err
}
