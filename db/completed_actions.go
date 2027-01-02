package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CompletedAction is one row of task_completed_actions.
type CompletedAction struct {
	ID             int64      `json:"id"`
	TaskID         int64      `json:"task_id"`
	ExplorationID  int64      `json:"exploration_id"`
	DedupKey       string     `json:"dedup_key"`
	AssetKey       string     `json:"asset_key"`
	ActionCategory string     `json:"action_category"`
	IntentID       int64      `json:"intent_id,omitempty"`
	ResultSummary  string     `json:"result_summary"`
	CompletedAt    time.Time  `json:"completed_at"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
}

const DefaultCompletedActionTTL = 24 * time.Hour

var completedActionURLRe = regexp.MustCompile(`https?://[^\s"'<>()\[\]]+`)

// NormalizeCompletedAssetKey resolves the canonical asset key for dedup: sorted
// asset_ids when present, otherwise normalized hostname/path tokens extracted
// from the intent summary. Omitting asset_ids therefore cannot bypass dedup.
func NormalizeCompletedAssetKey(assetIDs []int64, summary string) string {
	low := strings.ToLower(summary)
	found := map[string]bool{}
	for _, raw := range completedActionURLRe.FindAllString(low, -1) {
		raw = strings.TrimRight(raw, ".,;:'\"")
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		p = strings.TrimSuffix(p, "/")
		if p == "" {
			p = "/"
		}
		found[strings.ToLower(u.Hostname())+p] = true
	}
	if len(found) == 0 {
		// Host/path-ish tokens in free text ("app.example.com/login").
		for _, tok := range strings.FieldsFunc(low, func(r rune) bool {
			return r == ' ' || r == ',' || r == ';' || r == '"' || r == '\'' || r == ')' || r == '(' || r == '[' || r == ']'
		}) {
			tok = strings.Trim(tok, ".,;:")
			if strings.Contains(tok, "/") {
				host, path, _ := strings.Cut(tok, "/")
				if strings.Contains(host, ".") && !strings.Contains(host, "..") {
					found[host+"/"+strings.Trim(path, "/")] = true
				}
			} else if strings.Contains(tok, ".") && !strings.Contains(tok, "..") && !strings.HasPrefix(tok, ".") {
				found[tok] = true
			}
		}
	}
	if len(found) > 0 {
		keys := make([]string, 0, len(found))
		for k := range found {
			keys = append(keys, strings.TrimSuffix(k, "/"))
		}
		sort.Strings(keys)
		out := keys[:0]
		for _, k := range keys {
			if len(out) == 0 || out[len(out)-1] != k {
				out = append(out, k)
			}
		}
		return "host:" + strings.Join(out, ",")
	}
	// No host/path in the summary: fall back to the sorted asset ids.
	var ids []int64
	seenID := map[int64]bool{}
	for _, id := range assetIDs {
		if id > 0 && !seenID[id] {
			seenID[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) > 0 {
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = strconv.FormatInt(id, 10)
		}
		return "asset:" + strings.Join(parts, ",")
	}
	// No host/id: deterministic normalized-summary fallback so the same
	// unanchored intent still dedups.
	fallback := strings.Join(strings.Fields(low), " ")
	if r := []rune(fallback); len(r) > 120 {
		fallback = string(r[:120])
	}
	return "summary:" + fallback
}

// CompletedActionDedupKey is sha256(normalized_asset_key + "|" + action_category).
func CompletedActionDedupKey(assetKey, actionCategory string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(assetKey)) + "|" + strings.ToLower(strings.TrimSpace(actionCategory))))
	return hex.EncodeToString(sum[:])
}

// EffectiveCompletedActionTTL reads the optional completed_action_ttl_seconds
// setting, falling back to DefaultCompletedActionTTL.
func (d *DB) EffectiveCompletedActionTTL() time.Duration {
	if d != nil {
		if raw, ok, _ := d.GetSetting("completed_action_ttl_seconds"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 {
				return time.Duration(n) * time.Second
			}
		}
	}
	return DefaultCompletedActionTTL
}

// RecordCompletedAction upserts one canonical completed-action row.
func (d *DB) RecordCompletedAction(explorationID, intentID int64, assetKey, actionCategory, resultSummary string, ttl time.Duration) error {
	if d == nil || explorationID <= 0 || assetCategoryBlank(actionCategory) {
		return nil
	}
	var taskID int64
	if err := d.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL ORDER BY id LIMIT 1`, explorationID).Scan(&taskID); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	if ttl <= 0 {
		ttl = d.EffectiveCompletedActionTTL()
	}
	if strings.TrimSpace(assetKey) == "" {
		assetKey = "unknown"
	}
	key := CompletedActionDedupKey(assetKey, actionCategory)
	if len(resultSummary) > 240 {
		resultSummary = resultSummary[:240]
	}
	var intentArg any
	if intentID > 0 {
		intentArg = intentID
	}
	_, err := d.Exec(`
INSERT INTO task_completed_actions
    (task_id, exploration_id, dedup_key, asset_key, action_category, intent_id, result_summary, completed_at, expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,now(),now()+make_interval(secs => $8))
ON CONFLICT (task_id, dedup_key) DO UPDATE SET
    exploration_id=EXCLUDED.exploration_id,
    asset_key=EXCLUDED.asset_key,
    action_category=EXCLUDED.action_category,
    intent_id=EXCLUDED.intent_id,
    result_summary=EXCLUDED.result_summary,
    completed_at=now(),
    expires_at=EXCLUDED.expires_at`,
		taskID, explorationID, key, assetKey, actionCategory, intentArg, resultSummary, int64(ttl.Seconds()))
	return err
}

func assetCategoryBlank(s string) bool { return strings.TrimSpace(s) == "" }

// GetActiveCompletedAction returns the non-expired ledger row for dedupKey, or
// nil when none is active.
func (d *DB) GetActiveCompletedAction(taskID int64, dedupKey string) (*CompletedAction, error) {
	if d == nil || taskID <= 0 || strings.TrimSpace(dedupKey) == "" {
		return nil, nil
	}
	row := d.QueryRow(`
SELECT id, task_id, exploration_id, dedup_key, asset_key, action_category,
       COALESCE(intent_id,0), result_summary, completed_at, expires_at
FROM task_completed_actions
WHERE task_id=$1 AND dedup_key=$2
  AND (expires_at IS NULL OR expires_at > now())`, taskID, dedupKey)
	return scanCompletedAction(row)
}

func scanCompletedAction(row interface{ Scan(...any) error }) (*CompletedAction, error) {
	var a CompletedAction
	var expires sql.NullTime
	err := row.Scan(&a.ID, &a.TaskID, &a.ExplorationID, &a.DedupKey, &a.AssetKey, &a.ActionCategory,
		&a.IntentID, &a.ResultSummary, &a.CompletedAt, &expires)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if expires.Valid {
		t := expires.Time
		a.ExpiresAt = &t
	}
	return &a, nil
}

// ListCompletedActions returns recent non-expired completed actions for a task.
func (d *DB) ListCompletedActions(taskID int64, limit int) ([]CompletedAction, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := d.Query(`
SELECT id, task_id, exploration_id, dedup_key, asset_key, action_category,
       COALESCE(intent_id,0), result_summary, completed_at, expires_at
FROM task_completed_actions
WHERE task_id=$1 AND (expires_at IS NULL OR expires_at > now())
ORDER BY completed_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CompletedAction
	for rows.Next() {
		a, err := scanCompletedAction(rows)
		if err != nil {
			return nil, err
		}
		if a != nil {
			out = append(out, *a)
		}
	}
	return out, rows.Err()
}

// ListCompletedActionsByExploration resolves the task and returns its ledger.
func (d *DB) ListCompletedActionsByExploration(explorationID int64, limit int) ([]CompletedAction, error) {
	if d == nil || explorationID <= 0 {
		return nil, nil
	}
	var taskID int64
	if err := d.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL ORDER BY id LIMIT 1`, explorationID).Scan(&taskID); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return d.ListCompletedActions(taskID, limit)
}

// RecordIntentCompleted derives the canonical key and result summary from the
// settled intent node payload and writes the completed-action row.
func (s *ExplorationStore) RecordIntentCompleted(intentID int64) error {
	if s == nil || s.db == nil || intentID <= 0 {
		return nil
	}
	var raw []byte
	if err := s.db.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, intentID, s.expID).Scan(&raw); err != nil {
		return err
	}
	var p map[string]any
	_ = json.Unmarshal(raw, &p)
	summary, _ := p["summary"].(string)
	category, _ := p["action_category"].(string)
	assetKey, _ := p["asset_key"].(string)
	if strings.TrimSpace(assetKey) == "" {
		assetKey = NormalizeCompletedAssetKey(intentPayloadAssetIDList(p["asset_ids"]), summary)
	}
	if strings.TrimSpace(category) == "" {
		category = "verify"
	}
	ttlRaw := ""
	_ = ttlRaw
	return s.db.RecordCompletedAction(s.expID, intentID, assetKey, category, summary, 0)
}

func intentPayloadAssetIDList(v any) []int64 {
	out := []int64{}
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			switch n := e.(type) {
			case float64:
				out = append(out, int64(n))
			case int64:
				out = append(out, n)
			}
		}
	case []int64:
		out = append(out, x...)
	}
	return out
}
