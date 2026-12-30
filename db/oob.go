package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// OOBCallbackRecord is one persisted callback token row.
type OOBCallbackRecord struct {
	ID          int64  `json:"id"`
	TaskID      int64  `json:"task_id"`
	Token       string `json:"token"`
	Protocol    string `json:"protocol"`
	RequestHash string `json:"request_hash"`
	HitCount    int    `json:"hit_count"`
	ExpiresAt   string `json:"expires_at"`
	IntentID    int64  `json:"intent_id,omitempty"`
	FindingID   int64  `json:"finding_id,omitempty"`
	TrafficID   string `json:"traffic_id,omitempty"`
}

// CreateOOBCallback persists an issued callback token for one task.
func (s *AssetStore) CreateOOBCallback(taskID int64, token, protocol string, expiresAt time.Time) (int64, error) {
	if taskID <= 0 || strings.TrimSpace(token) == "" {
		return 0, fmt.Errorf("oob: task and token are required")
	}
	if protocol == "" {
		protocol = "http"
	}
	var id int64
	err := s.db.QueryRow(`INSERT INTO oob_callbacks(task_id, token, protocol, expires_at)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (task_id, token) DO UPDATE SET protocol=EXCLUDED.protocol, expires_at=EXCLUDED.expires_at
		RETURNING id`, taskID, token, protocol, expiresAt).Scan(&id)
	return id, err
}

// RecordOOBHit bumps the hit count and stores the request/response hashes for
// one task-scoped token. Returns false when the token does not belong to the
// task or has expired.
func (s *AssetStore) RecordOOBHit(taskID int64, token, requestHash, responseHash string) (bool, error) {
	res, err := s.db.Exec(`UPDATE oob_callbacks SET hit_count=hit_count+1, request_hash=$3, response_hash=$4
		WHERE task_id=$1 AND token=$2 AND expires_at > now()`, taskID, token, requestHash, responseHash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListOOBCallbacks returns one task's callback rows, newest first.
func (s *AssetStore) ListOOBCallbacks(taskID int64) ([]OOBCallbackRecord, error) {
	rows, err := s.db.Query(`SELECT id, task_id, token, protocol, request_hash, hit_count, COALESCE(expires_at::text,''),
		COALESCE(intent_id,0), COALESCE(finding_id, correlated_finding_id, 0), COALESCE(traffic_id,'')
		FROM oob_callbacks WHERE task_id=$1 ORDER BY created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OOBCallbackRecord
	for rows.Next() {
		var r OOBCallbackRecord
		if err := rows.Scan(&r.ID, &r.TaskID, &r.Token, &r.Protocol, &r.RequestHash, &r.HitCount, &r.ExpiresAt, &r.IntentID, &r.FindingID, &r.TrafficID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []OOBCallbackRecord{}
	}
	return out, nil
}

// ExpireOOBCallbacks deletes tokens whose expiry has passed. Returns the count.
func (s *AssetStore) ExpireOOBCallbacks(now time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM oob_callbacks WHERE expires_at <= $1`, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetOOBCallback returns one row by token, or nil when absent.
func (s *AssetStore) GetOOBCallback(taskID int64, token string) (*OOBCallbackRecord, error) {
	r := &OOBCallbackRecord{}
	err := s.db.QueryRow(`SELECT id, task_id, token, protocol, request_hash, hit_count, COALESCE(expires_at::text,'')
		FROM oob_callbacks WHERE task_id=$1 AND token=$2`, taskID, token).
		Scan(&r.ID, &r.TaskID, &r.Token, &r.Protocol, &r.RequestHash, &r.HitCount, &r.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}
