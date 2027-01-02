package memory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// distillTask is the deterministic (no-LLM) cross-task memory distiller: when a
// task reaches a terminal state, the durable knowledge it accumulated is
// promoted into the company-scoped memory pool so later tasks on the same
// estate start from it instead of re-deriving it. Idempotent: dedup on
// (company_id, category, content_hash) absorbs repeats.
//
// Sources:
//   - the task's active semantic memory entries (dead ends, bypasses, quirks);
//   - its verified/confirmed findings (class + summary + severity, one entry each).
func distillTask(ctx context.Context, d *db.DB, taskID int64) (int, error) {
	if d == nil || taskID <= 0 {
		return 0, errors.New("memory: distiller needs a database and task id")
	}
	companies, err := d.TaskCompanyIDsContext(ctx, taskID)
	if err != nil {
		return 0, err
	}
	if len(companies) == 0 {
		return 0, nil // no company scope → nothing shareable
	}
	expID, err := taskExplorationID(ctx, d, taskID)
	if err != nil {
		return 0, err
	}
	if expID <= 0 {
		return 0, nil
	}
	type promoted struct {
		category, title, content string
		provenance, trafficRef   string
		metadata                 map[string]any
	}
	var items []promoted

	// 1. Task-scoped semantic memories (skip the ephemeral default category).
	// Anti-poisoning gate: unverified_model entries and raw unverified target
	// HTTP response text are blocked from promotion to company/global scope
	// unless backed by a verified traffic_ref/finding or operator approval.
	rows, err := d.QueryContext(ctx, `
SELECT category, title, content, provenance, traffic_ref, COALESCE(source_node_id,0), metadata
FROM memory_entries
WHERE exploration_id=$1 AND kind='semantic' AND status='active'
  AND (expires_at IS NULL OR expires_at > now())
ORDER BY id`, expID)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var p promoted
		var prov, trafficRef string
		var sourceNode int64
		var metaRaw []byte
		if err := rows.Scan(&p.category, &p.title, &p.content, &prov, &trafficRef, &sourceNode, &metaRaw); err != nil {
			rows.Close()
			return 0, err
		}
		if strings.TrimSpace(p.content) == "" {
			continue
		}
		meta := map[string]any{}
		if len(metaRaw) > 0 && string(metaRaw) != "{}" {
			_ = json.Unmarshal(metaRaw, &meta)
		}
		entry := Entry{
			Kind: KindSemantic, Category: p.category, Title: p.title, Content: p.content,
			Provenance: prov, TrafficRef: trafficRef, SourceNodeID: sourceNode, Metadata: meta,
		}
		if !CanPromoteToScope(entry, ScopeCompany) {
			continue
		}
		items = append(items, promoted{category: p.category, title: p.title, content: p.content, provenance: normalizeProvenance(prov), trafficRef: trafficRef, metadata: meta})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	// 2. Verified / confirmed findings of the task.
	frows, err := d.QueryContext(ctx, `
SELECT vulnclass, name, severity, summary
FROM findings
WHERE task_id=$1
  AND (verification_status='verified' OR status IN ('confirmed','resolved'))
  AND summary <> ''
ORDER BY id`, taskID)
	if err != nil {
		return 0, err
	}
	for frows.Next() {
		var vc, name, sev, summary string
		if err := frows.Scan(&vc, &name, &sev, &summary); err != nil {
			frows.Close()
			return 0, err
		}
		title := strings.TrimSpace(name)
		if title == "" {
			title = vc
		}
		content := fmt.Sprintf("[%s] %s (%s): %s", strings.ToLower(strings.TrimSpace(sev)), title, vc, strings.TrimSpace(summary))
		items = append(items, promoted{category: "finding", title: title, content: content,
			provenance: ProvenanceVerifiedTool, metadata: map[string]any{"verified_finding": true}})
	}
	frows.Close()
	if err := frows.Err(); err != nil {
		return 0, err
	}

	n := 0
	for _, cid := range companies {
		if cid <= 0 {
			continue
		}
		company := New(d).Company(cid)
		for _, it := range items {
			entry := Entry{
				Kind: KindSemantic, Category: it.category, Title: it.title, Content: it.content,
				Scope: ScopeCompany, Provenance: it.provenance, TrafficRef: it.trafficRef, Metadata: it.metadata,
			}
			if entry.Provenance == "" {
				entry.Provenance = ProvenanceVerifiedTool
			}
			if !CanPromoteToScope(entry, ScopeCompany) {
				continue
			}
			_, inserted, err := company.Remember(ctx, entry)
			if err != nil {
				return n, err
			}
			if inserted {
				n++
			}
		}
	}
	return n, nil
}

func taskExplorationID(ctx context.Context, d *db.DB, taskID int64) (int64, error) {
	var expID int64
	err := d.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID)
	if err != nil {
		return 0, err
	}
	return expID, nil
}

// DistillTask is the exported entry point used by the server on a task's
// terminal transition (and for manual backfills).
func DistillTask(ctx context.Context, d *db.DB, taskID int64) (int, error) {
	return distillTask(ctx, d, taskID)
}
