package db

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// TaskProxyBinding is one persisted per-task proxy binding: offensive egress
// routing (mode "egress") or task-scoped browser traffic capture (mode
// "browser_capture"). Secrets never live here: proxy_id and jump_host_id
// reference operator-configured entries, and loopback_addr is a loopback
// host:port (or URL) only.
type TaskProxyBinding struct {
	ID           int64  `json:"id"`
	TaskID       int64  `json:"task_id"`
	ProxyID      string `json:"proxy_id"`
	LoopbackAddr string `json:"loopback_addr"`
	Mode         string `json:"mode"`
	JumpHostID   string `json:"jump_host_id"`
	CreatedAt    string `json:"created_at"`
}

func normalizeTaskProxyBinding(taskID int64, b TaskProxyBinding) (TaskProxyBinding, error) {
	if taskID <= 0 {
		return b, fmt.Errorf("task_proxy_bindings: task_id is required")
	}
	b.TaskID = taskID
	b.ProxyID = strings.TrimSpace(b.ProxyID)
	b.LoopbackAddr = strings.TrimSpace(b.LoopbackAddr)
	b.Mode = strings.TrimSpace(b.Mode)
	b.JumpHostID = strings.TrimSpace(b.JumpHostID)
	if b.Mode == "" {
		return b, fmt.Errorf("task_proxy_bindings: mode is required")
	}
	return b, nil
}

func scanTaskProxyBinding(scanner interface{ Scan(...any) error }) (TaskProxyBinding, error) {
	var b TaskProxyBinding
	err := scanner.Scan(&b.ID, &b.TaskID, &b.ProxyID, &b.LoopbackAddr, &b.Mode, &b.JumpHostID, &b.CreatedAt)
	return b, err
}

// AddTaskProxyBinding inserts one binding and returns the stored row.
func (s *AssetStore) AddTaskProxyBinding(taskID int64, b TaskProxyBinding) (TaskProxyBinding, error) {
	b, err := normalizeTaskProxyBinding(taskID, b)
	if err != nil {
		return b, err
	}
	return scanTaskProxyBinding(s.db.QueryRow(`INSERT INTO task_proxy_bindings(task_id, proxy_id, loopback_addr, mode, jump_host_id)
		VALUES ($1,$2,$3,$4,$5)
		RETURNING id, task_id, proxy_id, loopback_addr, mode, jump_host_id, COALESCE(created_at::text,'')`,
		b.TaskID, b.ProxyID, b.LoopbackAddr, b.Mode, b.JumpHostID))
}

// UpsertTaskProxyBinding replaces the task's binding for b.Mode, so a task has
// at most one live binding per mode (for example one browser capture proxy).
func (s *AssetStore) UpsertTaskProxyBinding(taskID int64, b TaskProxyBinding) (TaskProxyBinding, error) {
	b, err := normalizeTaskProxyBinding(taskID, b)
	if err != nil {
		return b, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return b, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DELETE FROM task_proxy_bindings WHERE task_id=$1 AND mode=$2`, b.TaskID, b.Mode); err != nil {
		return b, err
	}
	out, err := scanTaskProxyBinding(tx.QueryRow(`INSERT INTO task_proxy_bindings(task_id, proxy_id, loopback_addr, mode, jump_host_id)
		VALUES ($1,$2,$3,$4,$5)
		RETURNING id, task_id, proxy_id, loopback_addr, mode, jump_host_id, COALESCE(created_at::text,'')`,
		b.TaskID, b.ProxyID, b.LoopbackAddr, b.Mode, b.JumpHostID))
	if err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	return out, nil
}

// ListTaskProxyBindings returns one task's bindings, newest first.
func (s *AssetStore) ListTaskProxyBindings(taskID int64) ([]TaskProxyBinding, error) {
	rows, err := s.db.Query(`SELECT id, task_id, proxy_id, loopback_addr, mode, jump_host_id, COALESCE(created_at::text,'')
		FROM task_proxy_bindings WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskProxyBinding{}
	for rows.Next() {
		b, err := scanTaskProxyBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// LatestTaskProxyBinding returns the newest binding of one task and mode, or
// nil when none exists.
func (s *AssetStore) LatestTaskProxyBinding(taskID int64, mode string) (*TaskProxyBinding, error) {
	mode = strings.TrimSpace(mode)
	if taskID <= 0 || mode == "" {
		return nil, nil
	}
	b, err := scanTaskProxyBinding(s.db.QueryRow(`SELECT id, task_id, proxy_id, loopback_addr, mode, jump_host_id, COALESCE(created_at::text,'')
		FROM task_proxy_bindings WHERE task_id=$1 AND mode=$2 ORDER BY id DESC LIMIT 1`, taskID, mode))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// DeleteTaskProxyBindings removes one task's bindings for mode, or every mode
// when mode is empty. Returns the number of deleted rows.
func (s *AssetStore) DeleteTaskProxyBindings(taskID int64, mode string) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	mode = strings.TrimSpace(mode)
	var (
		res sql.Result
		err error
	)
	if mode == "" {
		res, err = s.db.Exec(`DELETE FROM task_proxy_bindings WHERE task_id=$1`, taskID)
	} else {
		res, err = s.db.Exec(`DELETE FROM task_proxy_bindings WHERE task_id=$1 AND mode=$2`, taskID, mode)
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// TaskScopeEgress returns the frozen task_scope_egress entries of one task.
func (s *AssetStore) TaskScopeEgress(taskID int64) ([]ScopeEgress, error) {
	if taskID <= 0 {
		return []ScopeEgress{}, nil
	}
	rows, err := s.db.Query(`SELECT kind, value FROM task_scope_egress WHERE task_id=$1 ORDER BY kind, value`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScopeEgress{}
	for rows.Next() {
		var e ScopeEgress
		if err := rows.Scan(&e.Kind, &e.Value); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// TaskRoutingEgress returns every approved egress grant of one task: the frozen
// task_scope_egress rows plus the operator-approved task_scope domains and
// CIDRs/IPs. It is the scope an offensive routing plan binds to; a read error
// must be treated as a fail-closed denial by callers.
func (s *AssetStore) TaskRoutingEgress(taskID int64) ([]ScopeEgress, error) {
	if taskID <= 0 {
		return []ScopeEgress{}, nil
	}
	rows, err := s.db.Query(`
SELECT kind, value FROM task_scope_egress WHERE task_id=$1
UNION
SELECT CASE WHEN kind IN ('cidr','ip','ip_range') THEN 'cidr' ELSE 'domain' END,
       COALESCE(NULLIF(domain,''), NULLIF(net::text,''), value)
FROM task_scope
WHERE task_id=$1 AND approved_by_operator=true AND COALESCE(expanded,false)=false
  AND kind IN ('domain','root_domain','subdomain','cidr','ip','ip_range')`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	out := []ScopeEgress{}
	for rows.Next() {
		var e ScopeEgress
		if err := rows.Scan(&e.Kind, &e.Value); err != nil {
			return nil, err
		}
		e.Kind = strings.ToLower(strings.TrimSpace(e.Kind))
		e.Value = strings.TrimSpace(e.Value)
		if e.Value == "" {
			continue
		}
		key := e.Kind + "\x00" + e.Value
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind == out[j].Kind {
			return out[i].Value < out[j].Value
		}
		return out[i].Kind < out[j].Kind
	})
	return out, nil
}
