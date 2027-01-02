package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

// ConsolidateTask promotes recurring corroborated episodic entries within one
// task into deduplicated semantic entries. Corroboration is deterministic:
// refs >= threshold, or >= threshold distinct episodic rows sharing the same
// (category, host, entity_key) identity. Safe to call periodically (idempotent
// via content_hash dedup).
func ConsolidateTask(ctx context.Context, d *db.DB, explorationID int64) (int, error) {
	if d == nil || explorationID <= 0 {
		return 0, errors.New("memory: consolidation needs database and exploration id")
	}
	threshold := 2
	if raw, ok, _ := d.GetSetting("memory_consolidate_min_refs"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 {
			threshold = n
		}
	}
	type row struct {
		id           int64
		kind         string
		category     string
		title        string
		content      string
		refs         int
		provenance   string
		host         string
		entityType   string
		entityKey    string
		confidence   float64
		trafficRef   string
		sourceNodeID int64
		metadata     []byte
		structured   []byte
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, kind, category, title, content, refs, provenance, host, entity_type, entity_key,
       confidence, traffic_ref, COALESCE(source_node_id,0), metadata, structured_data
FROM memory_entries
WHERE exploration_id=$1 AND status='active' AND (expires_at IS NULL OR expires_at > now())
  AND category <> 'session_checkpoint'
ORDER BY id DESC`, explorationID)
	if err != nil {
		return 0, err
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.kind, &r.category, &r.title, &r.content, &r.refs, &r.provenance,
			&r.host, &r.entityType, &r.entityKey, &r.confidence, &r.trafficRef, &r.sourceNodeID, &r.metadata, &r.structured); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	type group struct {
		rows       []row
		refSum     int
		best       row
		provenance string
	}
	groups := map[string]*group{}
	for _, r := range list {
		if r.kind != KindEpisodic {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(r.category)) + "|" + strings.ToLower(strings.TrimSpace(r.host)) + "|" + strings.TrimSpace(r.entityKey)
		if strings.HasSuffix(key, "||") || strings.TrimSpace(r.entityKey) == "" && strings.TrimSpace(r.host) == "" {
			// Fall back to category + sorted first tokens? Use exact content hash
			// grouping handled below via refs.
			key = strings.ToLower(strings.TrimSpace(r.category)) + "|" + contentFingerprint(r.content)
		}
		g := groups[key]
		if g == nil {
			g = &group{}
			groups[key] = g
		}
		g.rows = append(g.rows, r)
		g.refSum += r.refs
		if provenanceWeight(r.provenance) > provenanceWeight(g.provenance) {
			g.provenance = r.provenance
		}
		if g.best.id == 0 || r.refs > g.best.refs || (r.refs == g.best.refs && r.confidence > g.best.confidence) {
			g.best = r
		}
	}
	promoted := 0
	mem := New(d).Scope(explorationID)
	for _, g := range groups {
		if len(g.rows) < threshold && g.refSum < threshold {
			continue
		}
		// Pick the group's representative row, normalized by content hash dedup.
		best := g.best
		entry := Entry{
			Kind: KindSemantic, Category: best.category, Title: best.title, Content: best.content,
			Scope: ScopeTask, EntityType: best.entityType, Host: best.host, EntityKey: best.entityKey,
			Provenance: g.provenance, TrafficRef: best.trafficRef, Confidence: best.confidence,
			SourceNodeID: best.sourceNodeID,
		}
		if best.trafficRef != "" && provenanceWeight(entry.Provenance) < provenanceWeight(ProvenanceTrafficBound) {
			entry.Provenance = ProvenanceTrafficBound
		}
		var meta map[string]any
		if len(best.metadata) > 0 && string(best.metadata) != "{}" {
			_ = json.Unmarshal(best.metadata, &meta)
		}
		if meta == nil {
			meta = map[string]any{}
		}
		meta["consolidated_from_episodic"] = len(g.rows)
		entry.Metadata = meta
		if len(best.structured) > 0 && string(best.structured) != "{}" {
			var sd map[string]any
			if json.Unmarshal(best.structured, &sd) == nil {
				entry.StructuredData = sd
			}
		}
		// Guard: do not synthesize unverified semantic entries from raw target text.
		if looksLikeRawHTTPResponse(entry.Content) && entry.TrafficRef == "" {
			continue
		}
		if _, _, err := mem.Remember(ctx, entry); err == nil {
			promoted++
		}
	}
	return promoted, nil
}

func contentFingerprint(s string) string {
	norm := strings.ToLower(strings.Join(strings.Fields(s), " "))
	if len(norm) > 80 {
		norm = norm[:80]
	}
	return norm
}

// ListConflicts returns memory entries awaiting conflict review.
func ListConflicts(ctx context.Context, d *db.DB, limit int) ([]Hit, error) {
	if d == nil {
		return nil, errNoDB
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, kind, category, title, left(content, 400), refs, created_at, confidence, provenance,
       COALESCE(last_recalled_at, created_at), scope, entity_type, conflict_status, COALESCE(traffic_ref,'')
FROM memory_entries
WHERE status='active' AND conflict_status=$1
ORDER BY created_at DESC LIMIT $2`, ConflictPendingReview, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMemoryRows(rows, SourceMemory)
}

// ResolveConflict applies one conflict-review action to a pending row:
// accept (confirm current row and supersede older conflicting identity rows),
// supersede (retire the incoming row in favor of the existing one), delete
// (remove the pending row).
func ResolveConflict(ctx context.Context, d *db.DB, id int64, action string) error {
	if d == nil || id <= 0 {
		return errNoDB
	}
	action = strings.ToLower(strings.TrimSpace(action))
	var scope, host, entityType, entityKey string
	var explorationID sql.NullInt64
	var companyID sql.NullInt64
	err := d.QueryRowContext(ctx, `SELECT scope, host, entity_type, entity_key, exploration_id, company_id FROM memory_entries WHERE id=$1 AND status='active'`, id).
		Scan(&scope, &host, &entityType, &entityKey, &explorationID, &companyID)
	if err == sql.ErrNoRows {
		return errors.New("memory: conflict row not found")
	}
	if err != nil {
		return err
	}
	switch action {
	case "accept":
		_, err = d.ExecContext(ctx, `UPDATE memory_entries SET conflict_status=$2 WHERE id=$1`, id, ConflictResolved)
		if err != nil {
			return err
		}
		if entityKey != "" {
			if companyID.Valid {
				_, _ = d.ExecContext(ctx, `UPDATE memory_entries SET status='superseded' WHERE company_id=$1 AND status='active' AND id<>$2 AND scope=$3 AND host=$4 AND entity_type=$5 AND entity_key=$6`, companyID.Int64, id, scope, host, entityType, entityKey)
			} else if explorationID.Valid {
				_, _ = d.ExecContext(ctx, `UPDATE memory_entries SET status='superseded' WHERE exploration_id=$1 AND status='active' AND id<>$2 AND scope=$3 AND host=$4 AND entity_type=$5 AND entity_key=$6`, explorationID.Int64, id, scope, host, entityType, entityKey)
			}
		}
		return nil
	case "supersede":
		_, err = d.ExecContext(ctx, `UPDATE memory_entries SET status='superseded', conflict_status=$2 WHERE id=$1`, id, ConflictResolved)
		return err
	case "delete":
		_, err = d.ExecContext(ctx, `DELETE FROM memory_entries WHERE id=$1`, id)
		return err
	default:
		return fmt.Errorf("memory: action must be accept, supersede, or delete")
	}
}

// ConsolidateAll runs episodic->semantic consolidation across every
// exploration holding active episodic memory, bounded per tick.
func ConsolidateAll(ctx context.Context, d *db.DB, maxExplorations int) (int, error) {
	if d == nil {
		return 0, errNoDB
	}
	if maxExplorations <= 0 || maxExplorations > 500 {
		maxExplorations = 100
	}
	rows, err := d.QueryContext(ctx, `
SELECT DISTINCT exploration_id FROM memory_entries
WHERE exploration_id IS NOT NULL AND kind='episodic' AND status='active'
  AND category <> 'session_checkpoint' AND (expires_at IS NULL OR expires_at > now())
LIMIT $1`, maxExplorations)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	total := 0
	for _, id := range ids {
		if n, err := ConsolidateTask(ctx, d, id); err == nil {
			total += n
		}
	}
	return total, nil
}

// MemoryMaintenanceTick runs bounded periodic memory lifecycle work:
// episodic->semantic consolidation and recall metadata upkeep.
func MemoryMaintenanceTick(ctx context.Context, d *db.DB) (int, error) {
	return ConsolidateAll(ctx, d, 100)
}

// touchMemoryAccess is exposed for tests: sync helper for hit counting.
func touchMemoryAccess(ctx context.Context, d *db.DB, id int64) error {
	if d == nil || id <= 0 {
		return errNoDB
	}
	_, err := d.ExecContext(ctx, `UPDATE memory_entries SET hit_count=hit_count+1, last_recalled_at=now() WHERE id=$1`, id)
	return err
}

var _ = time.Now
