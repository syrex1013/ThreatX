package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
)

// TaskEgressRoute stores the operator-configured offensive egress plan for one
// task. The payload is an opaque JSONB document so egress/ can own its schema.
type TaskEgressRoute struct {
	TaskID    int64           `json:"task_id"`
	Plan      json.RawMessage `json:"plan"`
	UpdatedAt string          `json:"updated_at,omitempty"`
}

// SaveTaskEgressRoute upserts the task's persisted egress plan. An empty plan
// clears the route.
func (s *AssetStore) SaveTaskEgressRoute(taskID int64, plan []byte) error {
	if taskID <= 0 {
		return fmt.Errorf("task_egress_routes: task_id is required")
	}
	if len(plan) == 0 {
		_, err := s.db.Exec(`DELETE FROM task_egress_routes WHERE task_id=$1`, taskID)
		return err
	}
	if !json.Valid(plan) {
		return fmt.Errorf("task_egress_routes: plan is not valid JSON")
	}
	_, err := s.db.Exec(`INSERT INTO task_egress_routes(task_id, plan) VALUES ($1,$2::jsonb)
		ON CONFLICT (task_id) DO UPDATE SET plan=EXCLUDED.plan, updated_at=now()`, taskID, string(plan))
	return err
}

// GetTaskEgressRoute returns nil when no route is configured for the task.
func (s *AssetStore) GetTaskEgressRoute(taskID int64) (*TaskEgressRoute, error) {
	if taskID <= 0 {
		return nil, nil
	}
	var r TaskEgressRoute
	var raw []byte
	err := s.db.QueryRow(`SELECT task_id, plan, COALESCE(updated_at::text,'') FROM task_egress_routes WHERE task_id=$1`, taskID).
		Scan(&r.TaskID, &raw, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Plan = raw
	return &r, nil
}
