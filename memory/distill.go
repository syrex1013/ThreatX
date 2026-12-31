package memory

import (
	"context"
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
	}
	var items []promoted

	// 1. Task-scoped semantic memories (skip the ephemeral default category).
	rows, err := d.QueryContext(ctx, `
SELECT category, title, content
FROM memory_entries
WHERE exploration_id=$1 AND kind='semantic' AND status='active'
  AND (expires_at IS NULL OR expires_at > now())
ORDER BY id`, expID)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var p promoted
		if err := rows.Scan(&p.category, &p.title, &p.content); err != nil {
			rows.Close()
			return 0, err
		}
		if strings.TrimSpace(p.content) == "" {
			continue
		}
		items = append(items, p)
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
		items = append(items, promoted{category: "finding", title: title, content: content})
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
			_, inserted, err := company.Remember(ctx, Entry{
				Kind:     KindSemantic,
				Category: it.category,
				Title:    it.title,
				Content:  it.content,
			})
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
