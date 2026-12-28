package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ProtocolArtifact is one persisted artifact row (protocol_artifacts, migration
// 0035). Metadata carries summaries and references only; plaintext secrets
// belong in the existing secret store.
type ProtocolArtifact struct {
	ID         int64          `json:"id"`
	TaskID     int64          `json:"task_id"`
	AssetID    int64          `json:"asset_id"`
	Kind       string         `json:"kind"`
	StorageKey string         `json:"storage_key"`
	Metadata   map[string]any `json:"metadata"`
	CreatedAt  string         `json:"created_at"`
}

var protocolArtifactSecretKeys = map[string]bool{
	"secret": true, "client_secret": true, "app_secret": true,
	"password": true, "passwd": true, "token": true, "access_token": true,
	"refresh_token": true, "api_key": true, "apikey": true,
	"authorization": true, "cookie": true, "private_key": true,
}

func artifactKeyLooksSecret(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	k = strings.ReplaceAll(k, "-", "_")
	return protocolArtifactSecretKeys[k]
}

func artifactValueIsSecretRef(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	for _, p := range []string{"secret:", "secret://", "ref:", "ref://", "$secret:"} {
		if strings.HasPrefix(strings.ToLower(s), p) {
			return true
		}
	}
	return false
}

// validateArtifactMetadata rejects plaintext credential-shaped top-level or
// nested keys. Callers must redact values or reference the secret store.
func validateArtifactMetadata(v any) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if artifactKeyLooksSecret(k) && !artifactValueIsSecretRef(val) {
				return fmt.Errorf("protocol_artifacts: metadata key %q must reference the secret store, not hold a plaintext secret", k)
			}
			if err := validateArtifactMetadata(val); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range x {
			if err := validateArtifactMetadata(item); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeArtifactMetadata(raw []byte) map[string]any {
	m := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	if m == nil {
		m = map[string]any{}
	}
	return m
}

// CreateProtocolArtifact inserts one artifact row and returns it.
func (s *AssetStore) CreateProtocolArtifact(taskID, assetID int64, kind, storageKey string, metadata map[string]any) (*ProtocolArtifact, error) {
	kind = strings.TrimSpace(kind)
	if taskID <= 0 {
		return nil, fmt.Errorf("protocol_artifacts: task_id is required")
	}
	if kind == "" {
		return nil, fmt.Errorf("protocol_artifacts: kind is required")
	}
	if assetID < 0 {
		return nil, fmt.Errorf("protocol_artifacts: asset_id must be non-negative")
	}
	if len(kind) > 128 || len(storageKey) > 2048 {
		return nil, fmt.Errorf("protocol_artifacts: kind or storage_key is too long")
	}
	if metadata == nil {
		metadata = map[string]any{}
	}
	if err := validateArtifactMetadata(metadata); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(metadata)
	if err != nil {
		return nil, fmt.Errorf("protocol_artifacts: metadata: %w", err)
	}
	art := &ProtocolArtifact{
		TaskID: taskID, AssetID: assetID, Kind: kind, StorageKey: storageKey, Metadata: metadata,
	}
	err = s.db.QueryRow(`INSERT INTO protocol_artifacts(task_id, asset_id, kind, storage_key, metadata)
		VALUES ($1,$2,$3,$4,$5) RETURNING id, COALESCE(created_at::text,'')`,
		taskID, assetID, kind, storageKey, raw).Scan(&art.ID, &art.CreatedAt)
	if err != nil {
		return nil, err
	}
	return art, nil
}

// ListProtocolArtifacts returns one task's artifacts, optionally filtered by
// kind (empty means every kind), newest first.
func (s *AssetStore) ListProtocolArtifacts(taskID int64, kind string) ([]ProtocolArtifact, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("protocol_artifacts: task_id is required")
	}
	rows, err := s.db.Query(`SELECT id, task_id, asset_id, kind, storage_key, metadata, COALESCE(created_at::text,'')
		FROM protocol_artifacts WHERE task_id=$1 AND ($2='' OR kind=$2)
		ORDER BY created_at DESC, id DESC`, taskID, strings.TrimSpace(kind))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProtocolArtifact{}
	for rows.Next() {
		var a ProtocolArtifact
		var raw []byte
		if err := rows.Scan(&a.ID, &a.TaskID, &a.AssetID, &a.Kind, &a.StorageKey, &raw, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.Metadata = decodeArtifactMetadata(raw)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// GetProtocolArtifact returns one task-scoped artifact, or nil when absent.
func (s *AssetStore) GetProtocolArtifact(taskID, id int64) (*ProtocolArtifact, error) {
	if taskID <= 0 || id <= 0 {
		return nil, fmt.Errorf("protocol_artifacts: task_id and id are required")
	}
	var a ProtocolArtifact
	var raw []byte
	err := s.db.QueryRow(`SELECT id, task_id, asset_id, kind, storage_key, metadata, COALESCE(created_at::text,'')
		FROM protocol_artifacts WHERE task_id=$1 AND id=$2`, taskID, id).
		Scan(&a.ID, &a.TaskID, &a.AssetID, &a.Kind, &a.StorageKey, &raw, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.Metadata = decodeArtifactMetadata(raw)
	return &a, nil
}

// DeleteProtocolArtifact removes one task-scoped artifact. Returns true when a
// row was deleted.
func (s *AssetStore) DeleteProtocolArtifact(taskID, id int64) (bool, error) {
	if taskID <= 0 || id <= 0 {
		return false, fmt.Errorf("protocol_artifacts: task_id and id are required")
	}
	res, err := s.db.Exec(`DELETE FROM protocol_artifacts WHERE task_id=$1 AND id=$2`, taskID, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
