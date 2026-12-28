package db

import (
	"fmt"
	"strings"
)

// FailedAngle is one recorded dead-end: an approach that was tried and failed,
// kept so later workers and planners do not repeat it blindly.
type FailedAngle struct {
	ID        int64  `json:"id"`
	Worker    string `json:"worker"`
	Host      string `json:"host"`
	Angle     string `json:"angle"`
	Reason    string `json:"reason"`
	CreatedAt string `json:"created_at"`
}

// AddFailedAngle records one failed approach. Empty angle is rejected.
func (s *AssetStore) AddFailedAngle(taskID int64, worker, host, angle, reason string) (int64, error) {
	angle = strings.TrimSpace(angle)
	if taskID <= 0 || angle == "" {
		return 0, fmt.Errorf("failed_angle: task and angle are required")
	}
	var id int64
	err := s.db.QueryRow(`INSERT INTO failed_angles(task_id, worker, host, angle, reason)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`, taskID, worker, host, angle, reason).Scan(&id)
	return id, err
}

// ListFailedAngles returns the most recent dead-ends for a task (newest first,
// capped at limit).
func (s *AssetStore) ListFailedAngles(taskID int64, limit int) ([]FailedAngle, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := s.db.Query(`SELECT id, worker, host, angle, reason, COALESCE(created_at::text,'')
		FROM failed_angles WHERE task_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FailedAngle
	for rows.Next() {
		var f FailedAngle
		if err := rows.Scan(&f.ID, &f.Worker, &f.Host, &f.Angle, &f.Reason, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []FailedAngle{}
	}
	return out, nil
}
