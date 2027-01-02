package db

import (
	"context"
	"fmt"
	"time"
)

// RetentionConfig controls operational-table retention. A zero or negative day
// count disables pruning for that table.
type RetentionConfig struct {
	Enabled        bool `json:"enabled"`
	ActivityDays   int  `json:"activity_days"`
	LLMRecordsDays int  `json:"llm_records_days"`
	LLMUsageDays   int  `json:"llm_usage_days"`
	AuditDays      int  `json:"audit_days"`
}

// RetentionResult reports one retention pass.
type RetentionResult struct {
	RolledUpUsage int64             `json:"rolled_up_usage"`
	Deleted       map[string]int64  `json:"deleted"`
	Preview       bool              `json:"preview,omitempty"`
	Cutoffs       map[string]string `json:"cutoffs"`
}

func retentionCutoff(days int, now time.Time) (time.Time, bool) {
	if days <= 0 {
		return time.Time{}, false
	}
	return now.AddDate(0, 0, -days), true
}

// PreviewRetention returns how many rows each retention rule would prune.
func (d *DB) PreviewRetention(ctx context.Context, cfg RetentionConfig) (RetentionResult, error) {
	return d.runRetention(ctx, cfg, true)
}

// RunRetention rolls up and prunes operational rows older than the configured
// cutoffs: llm_usage is aggregated into usage_rollups before its raw rows are
// deleted so historical totals survive retention.
func (d *DB) RunRetention(ctx context.Context, cfg RetentionConfig) (RetentionResult, error) {
	return d.runRetention(ctx, cfg, false)
}

func (d *DB) runRetention(ctx context.Context, cfg RetentionConfig, preview bool) (RetentionResult, error) {
	res := RetentionResult{Deleted: map[string]int64{}, Preview: preview, Cutoffs: map[string]string{}}
	if !cfg.Enabled {
		return res, nil
	}
	now := time.Now().UTC()
	type rule struct {
		name  string
		days  int
		table string
		tsCol string
	}
	rules := []rule{
		{"activity", cfg.ActivityDays, "activity", "created_at"},
		{"llm_records", cfg.LLMRecordsDays, "llm_records", "ts"},
		{"llm_usage", cfg.LLMUsageDays, "llm_usage", "ts"},
		{"audit_events", cfg.AuditDays, "audit_events", "ts"},
	}
	for _, r := range rules {
		cutoff, ok := retentionCutoff(r.days, now)
		if !ok {
			res.Deleted[r.name] = 0
			continue
		}
		res.Cutoffs[r.name] = cutoff.Format(time.RFC3339)
		if r.name == "llm_usage" && !preview {
			tag, err := d.ExecContext(ctx, `INSERT INTO usage_rollups(day, profile_name, model, calls, input_tokens, output_tokens, cache_read, cache_write)
				SELECT (ts AT TIME ZONE 'UTC')::date, COALESCE(profile_name,''), COALESCE(model,''), count(*),
				       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
				       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
				FROM llm_usage WHERE ts < $1 GROUP BY 1,2,3
				ON CONFLICT (day, profile_name, model) DO UPDATE SET
				  calls = usage_rollups.calls + EXCLUDED.calls,
				  input_tokens = usage_rollups.input_tokens + EXCLUDED.input_tokens,
				  output_tokens = usage_rollups.output_tokens + EXCLUDED.output_tokens,
				  cache_read = usage_rollups.cache_read + EXCLUDED.cache_read,
				  cache_write = usage_rollups.cache_write + EXCLUDED.cache_write`, cutoff)
			if err != nil {
				return res, fmt.Errorf("rollup llm_usage: %w", err)
			}
			res.RolledUpUsage, _ = tag.RowsAffected()
		}
		if preview {
			var n int64
			if err := d.QueryRowContext(ctx, `SELECT count(*) FROM `+r.table+` WHERE `+r.tsCol+` < $1`, cutoff).Scan(&n); err != nil {
				return res, fmt.Errorf("preview %s: %w", r.name, err)
			}
			res.Deleted[r.name] = n
			continue
		}
		tag, err := d.ExecContext(ctx, `DELETE FROM `+r.table+` WHERE `+r.tsCol+` < $1`, cutoff)
		if err != nil {
			return res, fmt.Errorf("prune %s: %w", r.name, err)
		}
		res.Deleted[r.name], _ = tag.RowsAffected()
	}
	return res, nil
}
