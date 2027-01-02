package db

import (
	"database/sql"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// SessionVaultMetadata is the non-secret metadata persisted for one RAM-only
// role session.
type SessionVaultMetadata struct {
	Role        string     `json:"role"`
	Origin      string     `json:"origin"`
	CookieNames []string   `json:"cookie_names"`
	HeaderNames []string   `json:"header_names"`
	SyncedAt    time.Time  `json:"synced_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Status      string     `json:"status"`
}

func splitNameList(s string) []string {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return []string{}
	}
	var out []string
	if strings.HasPrefix(raw, "[") {
		_ = json.Unmarshal([]byte(raw), &out)
	} else {
		for _, p := range strings.Split(raw, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

func joinNameList(xs []string) string {
	seen := map[string]bool{}
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		x = strings.TrimSpace(x)
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// UpsertSessionVaultMetadata records non-secret metadata for (task, role).
// Only names/timestamps/status are written; no cookie/header values.
func (d *DB) UpsertSessionVaultMetadata(taskID int64, role, origin string, cookieNames, headerNames []string, expiresAt *time.Time, status string) error {
	if d == nil || taskID <= 0 || strings.TrimSpace(role) == "" {
		return sql.ErrNoRows
	}
	if status == "" {
		status = "active"
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var roleID int64
	if err := tx.QueryRow(`INSERT INTO task_auth_roles(task_id, label) VALUES ($1,$2)
		ON CONFLICT (task_id, label) DO UPDATE SET label=EXCLUDED.label RETURNING id`, taskID, role).Scan(&roleID); err != nil {
		return err
	}
	var exp any
	if expiresAt != nil && !expiresAt.IsZero() {
		exp = *expiresAt
	}
	cn, hn := joinNameList(cookieNames), joinNameList(headerNames)
	// Keep legacy columns populated too (cookie_hash empty, header_names legacy).
	_, err = tx.Exec(`
INSERT INTO task_auth_sessions
    (task_id, role_id, role, origin, cookie_hash, cookie_names, header_names, note, synced_at, expires_at, status)
VALUES ($1,$2,$3,$4,'',$5,$6,'',now(),$7,$8)
ON CONFLICT (task_id, role) WHERE role <> '' DO UPDATE SET
    role_id=EXCLUDED.role_id, origin=EXCLUDED.origin, cookie_names=EXCLUDED.cookie_names,
    header_names=EXCLUDED.header_names, synced_at=now(), expires_at=EXCLUDED.expires_at, status=EXCLUDED.status`,
		taskID, roleID, role, origin, cn, hn, exp, status)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ListSessionVaultMetadata returns metadata rows for a task, newest synced first.
func (d *DB) ListSessionVaultMetadata(taskID int64) ([]SessionVaultMetadata, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`
SELECT role, origin, cookie_names, header_names, COALESCE(synced_at, created_at), expires_at, status
FROM task_auth_sessions
WHERE task_id=$1 AND role <> ''
ORDER BY COALESCE(synced_at, created_at) DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionVaultMetadata
	for rows.Next() {
		var m SessionVaultMetadata
		var cn, hn string
		var exp sql.NullTime
		if err := rows.Scan(&m.Role, &m.Origin, &cn, &hn, &m.SyncedAt, &exp, &m.Status); err != nil {
			return nil, err
		}
		m.CookieNames = splitNameList(cn)
		m.HeaderNames = splitNameList(hn)
		if exp.Valid {
			t := exp.Time
			m.ExpiresAt = &t
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteSessionVaultMetadata removes the metadata row for (task, role).
func (d *DB) DeleteSessionVaultMetadata(taskID int64, role string) error {
	if d == nil || taskID <= 0 {
		return nil
	}
	if role == "" {
		_, err := d.Exec(`DELETE FROM task_auth_sessions WHERE task_id=$1 AND role <> ''`, taskID)
		return err
	}
	_, err := d.Exec(`DELETE FROM task_auth_sessions WHERE task_id=$1 AND role=$2`, taskID, role)
	return err
}
