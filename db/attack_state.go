package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// AttackState is one host's pivot map row: proven accesses, recovered accounts,
// discovered non-web services and host-to-host pivot paths. It persists for the
// task lifetime and is never evicted; every change also appends an immutable
// event so history survives compaction.
type AttackState struct {
	TaskID    int64  `json:"task_id"`
	Host      string `json:"host"`
	Accesses  []any  `json:"proven_accesses"`
	Accounts  []any  `json:"accounts"`
	Services  []any  `json:"services"`
	Pivots    []any  `json:"pivots"`
	UpdatedAt string `json:"updated_at"`
}

// AttackStatePatch carries the optional increments of one upsert.
type AttackStatePatch struct {
	Accesses []any
	Accounts []any
	Services []any
	Pivots   []any
	Kind     string
	Event    map[string]any
}

// maxAttackStateItems caps each per-host list so a long run cannot grow one
// row's JSONB without bound. New entries are deduplicated before the cap; the
// oldest are kept and new distinct entries beyond the cap are ignored.
const maxAttackStateItems = 200

// ScaleAttackStatePatch normalises a patch: deduplicate by canonical JSON.
func mergeAttackStateItems(existing, add []any) []any {
	out := make([]any, 0, len(existing)+len(add))
	seen := map[string]bool{}
	key := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	for _, v := range existing {
		k := key(v)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, v)
	}
	for _, v := range add {
		k := key(v)
		if seen[k] {
			continue
		}
		if len(out) >= maxAttackStateItems {
			break
		}
		seen[k] = true
		out = append(out, v)
	}
	return out
}

func decodeAnyList(raw []byte) []any {
	var out []any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	if out == nil {
		out = []any{}
	}
	return out
}

func encodeAnyList(v []any) []byte {
	if v == nil {
		v = []any{}
	}
	b, _ := json.Marshal(v)
	return b
}

// UpsertAttackState merges patch into the host's row and appends the change
// event, in one transaction. A host is never removed.
func (s *AssetStore) UpsertAttackState(taskID int64, host string, patch AttackStatePatch) error {
	host = strings.TrimSpace(host)
	if taskID <= 0 || host == "" {
		return fmt.Errorf("attack_state: task and host are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var rawA, rawC, rawS, rawP []byte
	err = tx.QueryRow(`SELECT proven_accesses, accounts, services, pivots FROM attack_states
		WHERE task_id=$1 AND host=$2 FOR UPDATE`, taskID, host).Scan(&rawA, &rawC, &rawS, &rawP)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	a := mergeAttackStateItems(decodeAnyList(rawA), patch.Accesses)
	c := mergeAttackStateItems(decodeAnyList(rawC), patch.Accounts)
	sv := mergeAttackStateItems(decodeAnyList(rawS), patch.Services)
	p := mergeAttackStateItems(decodeAnyList(rawP), patch.Pivots)
	if _, err := tx.Exec(`INSERT INTO attack_states(task_id, host, proven_accesses, accounts, services, pivots, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,now())
		ON CONFLICT (task_id, host) DO UPDATE SET
		  proven_accesses=EXCLUDED.proven_accesses, accounts=EXCLUDED.accounts,
		  services=EXCLUDED.services, pivots=EXCLUDED.pivots, updated_at=now()`,
		taskID, host, encodeAnyList(a), encodeAnyList(c), encodeAnyList(sv), encodeAnyList(p)); err != nil {
		return err
	}
	kind := patch.Kind
	if kind == "" {
		kind = "update"
	}
	payload, _ := json.Marshal(patch.Event)
	if _, err := tx.Exec(`INSERT INTO attack_state_events(task_id, host, kind, payload)
		VALUES ($1,$2,$3,$4)`, taskID, host, kind, payload); err != nil {
		return err
	}
	return tx.Commit()
}

// ListAttackStates returns every host row of one task, host-sorted.
func (s *AssetStore) ListAttackStates(taskID int64) ([]AttackState, error) {
	rows, err := s.db.Query(`SELECT task_id, host, proven_accesses, accounts, services, pivots, COALESCE(updated_at::text,'')
		FROM attack_states WHERE task_id=$1 ORDER BY host`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AttackState
	for rows.Next() {
		var st AttackState
		var a, c, sv, p []byte
		if err := rows.Scan(&st.TaskID, &st.Host, &a, &c, &sv, &p, &st.UpdatedAt); err != nil {
			return nil, err
		}
		st.Accesses, st.Accounts, st.Services, st.Pivots =
			decodeAnyList(a), decodeAnyList(c), decodeAnyList(sv), decodeAnyList(p)
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []AttackState{}
	}
	return out, nil
}

// GetAttackState returns one host row, or nil when absent.
func (s *AssetStore) GetAttackState(taskID int64, host string) (*AttackState, error) {
	st := &AttackState{TaskID: taskID, Host: host}
	var a, c, sv, p []byte
	err := s.db.QueryRow(`SELECT proven_accesses, accounts, services, pivots, COALESCE(updated_at::text,'')
		FROM attack_states WHERE task_id=$1 AND host=$2`, taskID, host).Scan(&a, &c, &sv, &p, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	st.Accesses, st.Accounts, st.Services, st.Pivots =
		decodeAnyList(a), decodeAnyList(c), decodeAnyList(sv), decodeAnyList(p)
	return st, nil
}


