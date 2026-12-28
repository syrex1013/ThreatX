package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Task execution modes. Persisted in task_execution_modes (migration 0035)
// keyed by task id. Default behavior is unchanged when no row exists.
const (
	TaskModeStandard = ""
	TaskModeFastCTF  = "fast_ctf"
	TaskModeLean     = "lean"

	// DefaultLeanToolOutputBytes is the per-tool output byte cap used by lean
	// execution when the task did not configure a smaller cap.
	DefaultLeanToolOutputBytes = 8 * 1024
	// DefaultStallEscalationThreshold is the number of consecutive stalled
	// planning rounds before a task escalates to a stronger profile.
	DefaultStallEscalationThreshold = 1
)

// TaskModeOptions is the persisted task-scoped configuration for fast_ctf,
// lean execution, direct goal seeding and stall escalation.
type TaskModeOptions struct {
	FastCTF               bool `json:"fast_ctf,omitempty"`
	SkipGoalDecomposition bool `json:"skip_goal_decomposition,omitempty"`
	// SeedGoals are materialized directly when decomposition is skipped. When
	// empty the task goal itself becomes the single goal.
	SeedGoals []string `json:"seed_goals,omitempty"`
	Lean      bool     `json:"lean,omitempty"`
	// LeanToolWhitelist restricts worker tools to exactly these names. Empty
	// falls back to DefaultLeanToolWhitelist().
	LeanToolWhitelist []string `json:"lean_tool_whitelist,omitempty"`
	// LeanToolOutputBytes caps a single tool result's byte length in lean mode.
	LeanToolOutputBytes int `json:"lean_tool_output_bytes,omitempty"`
	// EscalationProfileIDs are the configured stronger reasoning profiles the
	// stall escalation may switch to, in preference order.
	EscalationProfileIDs []int64 `json:"escalation_profile_ids,omitempty"`
	// StallEscalationThreshold is the consecutive-stall threshold (default 1).
	StallEscalationThreshold int `json:"stall_escalation_threshold,omitempty"`
	// Escalation bookkeeping, maintained by RecordTaskStallEscalation.
	EscalatedProfileID   int64  `json:"escalated_profile_id,omitempty"`
	EscalationCount      int    `json:"escalation_count,omitempty"`
	LastEscalationReason string `json:"last_escalation_reason,omitempty"`
}

// TaskExecutionMode is one persisted task_execution_modes row.
type TaskExecutionMode struct {
	TaskID    int64           `json:"task_id"`
	Mode      string          `json:"mode"`
	Options   TaskModeOptions `json:"options"`
	UpdatedAt time.Time       `json:"updated_at,omitempty"`
}

// DefaultLeanToolWhitelist is the minimal worker tool set used when lean mode
// has no explicit whitelist. Only these tools remain available.
func DefaultLeanToolWhitelist() []string {
	return []string{"Bash", "Read", "Write", "Edit", "get_intent_context", "record_fact", "report_finding", "insert_assets"}
}

// FastCTF reports whether the task uses fast CTF pacing.
func (o TaskModeOptions) IsFastCTF() bool { return o.FastCTF }

// IsLean reports whether the task uses lean execution.
func (o TaskModeOptions) IsLean() bool { return o.Lean }

// SkipDecomposition reports whether goal decomposition should be bypassed.
// Lean mode always seeds goals directly, matching its reduced-context design.
func (o TaskModeOptions) SkipDecomposition() bool {
	return o.SkipGoalDecomposition || o.Lean
}

// LeanOutputCap returns the effective per-tool output byte cap (0 = no cap).
func (o TaskModeOptions) LeanOutputCap() int {
	if !o.Lean {
		return 0
	}
	if o.LeanToolOutputBytes > 0 {
		return o.LeanToolOutputBytes
	}
	return DefaultLeanToolOutputBytes
}

// EffectiveWhitelist returns the explicit lean whitelist or the default set.
func (o TaskModeOptions) EffectiveWhitelist() []string {
	if len(o.LeanToolWhitelist) > 0 {
		return append([]string(nil), o.LeanToolWhitelist...)
	}
	return DefaultLeanToolWhitelist()
}

// EffectiveStallThreshold returns the configured threshold or the default.
func (o TaskModeOptions) EffectiveStallThreshold() int {
	if o.StallEscalationThreshold > 0 {
		return o.StallEscalationThreshold
	}
	return DefaultStallEscalationThreshold
}

// IsZero reports whether no mode or option is set (default behavior).
func (o TaskModeOptions) IsZero() bool {
	return !o.FastCTF && !o.SkipGoalDecomposition && !o.Lean &&
		len(o.SeedGoals) == 0 && len(o.LeanToolWhitelist) == 0 &&
		o.LeanToolOutputBytes == 0 && len(o.EscalationProfileIDs) == 0 &&
		o.StallEscalationThreshold == 0 && o.EscalatedProfileID == 0 &&
		o.EscalationCount == 0 && o.LastEscalationReason == ""
}

// NormalizeTaskModeOptions validates and canonicalizes a mode string and
// options. Empty mode with no flags stays the default (standard) behavior.
func NormalizeTaskModeOptions(mode string, opts TaskModeOptions) (string, TaskModeOptions, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case TaskModeStandard, TaskModeFastCTF, TaskModeLean:
	case "fast-ctf", "ctf", "ctf_fast":
		m = TaskModeFastCTF
	default:
		return "", opts, fmt.Errorf("invalid task execution mode %q", mode)
	}
	if m == TaskModeFastCTF {
		opts.FastCTF = true
	}
	if m == TaskModeLean {
		opts.Lean = true
	}
	if m == TaskModeStandard {
		if opts.FastCTF {
			m = TaskModeFastCTF
		} else if opts.Lean {
			m = TaskModeLean
		}
	}
	opts.SeedGoals = cleanStrings(opts.SeedGoals, 32)
	opts.LeanToolWhitelist = cleanStrings(opts.LeanToolWhitelist, 128)
	if opts.Lean && opts.LeanToolOutputBytes <= 0 {
		opts.LeanToolOutputBytes = DefaultLeanToolOutputBytes
	}
	if opts.LeanToolOutputBytes < 0 {
		return "", opts, fmt.Errorf("lean_tool_output_bytes must be non-negative")
	}
	if opts.LeanToolOutputBytes > 1<<20 {
		return "", opts, fmt.Errorf("lean_tool_output_bytes is capped at %d", 1<<20)
	}
	if opts.StallEscalationThreshold < 0 {
		return "", opts, fmt.Errorf("stall_escalation_threshold must be non-negative")
	}
	if opts.Lean || opts.FastCTF {
		if opts.StallEscalationThreshold == 0 {
			opts.StallEscalationThreshold = DefaultStallEscalationThreshold
		}
	}
	seen := map[int64]bool{}
	ids := make([]int64, 0, len(opts.EscalationProfileIDs))
	for _, id := range opts.EscalationProfileIDs {
		if id <= 0 || seen[id] {
			return "", opts, fmt.Errorf("invalid or duplicate escalation profile id %d", id)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	opts.EscalationProfileIDs = ids
	return m, opts, nil
}

func cleanStrings(in []string, maxItems int) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, min(len(in), maxItems))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

// insertTaskExecutionMode writes the mode row inside the task-creation tx.
func insertTaskExecutionMode(tx *sql.Tx, taskID int64, mode string, opts TaskModeOptions) error {
	raw, err := json.Marshal(opts)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO task_execution_modes(task_id, mode, options)
VALUES ($1,$2,$3::jsonb)
ON CONFLICT (task_id) DO UPDATE SET mode=EXCLUDED.mode, options=EXCLUDED.options, updated_at=now()`, taskID, mode, string(raw))
	return err
}

// SaveTaskExecutionMode upserts a task's execution mode. Escalation bookkeeping
// fields are preserved unless the caller supplies new values.
func (d *DB) SaveTaskExecutionMode(taskID int64, mode string, opts TaskModeOptions) (*TaskExecutionMode, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("task id must be positive")
	}
	normMode, normOpts, err := NormalizeTaskModeOptions(mode, opts)
	if err != nil {
		return nil, err
	}
	existing, err := d.GetTaskExecutionMode(taskID)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		if normOpts.EscalatedProfileID == 0 {
			normOpts.EscalatedProfileID = existing.Options.EscalatedProfileID
		}
		if normOpts.EscalationCount == 0 {
			normOpts.EscalationCount = existing.Options.EscalationCount
		}
		if normOpts.LastEscalationReason == "" {
			normOpts.LastEscalationReason = existing.Options.LastEscalationReason
		}
	}
	raw, err := json.Marshal(normOpts)
	if err != nil {
		return nil, err
	}
	var updated time.Time
	err = d.QueryRow(`INSERT INTO task_execution_modes(task_id, mode, options)
VALUES ($1,$2,$3::jsonb)
ON CONFLICT (task_id) DO UPDATE SET mode=EXCLUDED.mode, options=EXCLUDED.options, updated_at=now()
RETURNING updated_at`, taskID, normMode, string(raw)).Scan(&updated)
	if err != nil {
		return nil, err
	}
	return &TaskExecutionMode{TaskID: taskID, Mode: normMode, Options: normOpts, UpdatedAt: updated}, nil
}

// GetTaskExecutionMode returns the task's persisted mode row, or nil when the
// task has no mode (default behavior).
func (d *DB) GetTaskExecutionMode(taskID int64) (*TaskExecutionMode, error) {
	if taskID <= 0 {
		return nil, nil
	}
	var (
		mode      string
		raw       []byte
		updatedAt time.Time
	)
	err := d.QueryRow(`SELECT mode, options, updated_at FROM task_execution_modes WHERE task_id=$1`, taskID).Scan(&mode, &raw, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// A pre-0035 database may not have the table at all.
	var rec TaskExecutionMode
	rec.TaskID = taskID
	rec.Mode = mode
	rec.UpdatedAt = updatedAt
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &rec.Options); err != nil {
			return nil, fmt.Errorf("decode task execution mode options: %w", err)
		}
	}
	if rec.Mode == TaskModeFastCTF {
		rec.Options.FastCTF = true
	}
	if rec.Mode == TaskModeLean {
		rec.Options.Lean = true
	}
	return &rec, nil
}

// GetTaskExecutionMode on AssetStore lets agent tools read task mode through
// the store they already hold.
func (s *AssetStore) GetTaskExecutionMode(taskID int64) (*TaskExecutionMode, error) {
	if s == nil {
		return nil, nil
	}
	return s.db.GetTaskExecutionMode(taskID)
}

// SaveTaskExecutionMode on AssetStore writes a task's mode from the mode tool.
func (s *AssetStore) SaveTaskExecutionMode(taskID int64, mode string, opts TaskModeOptions) (*TaskExecutionMode, error) {
	if s == nil {
		return nil, fmt.Errorf("asset store unavailable")
	}
	return s.db.SaveTaskExecutionMode(taskID, mode, opts)
}

// RecordTaskStallEscalation increments task-scoped escalation bookkeeping after
// a stall-triggered profile switch.
func (d *DB) RecordTaskStallEscalation(taskID, profileID int64, reason string) error {
	existing, err := d.GetTaskExecutionMode(taskID)
	if err != nil {
		return err
	}
	mode := TaskModeStandard
	opts := TaskModeOptions{}
	if existing != nil {
		mode, opts = existing.Mode, existing.Options
	}
	opts.EscalatedProfileID = profileID
	opts.EscalationCount++
	opts.LastEscalationReason = truncateUTF8(strings.TrimSpace(reason), 1000)
	_, err = d.SaveTaskExecutionMode(taskID, mode, opts)
	return err
}

// PromoteTaskLLMProfile task-scoped escalates the task's failover chain cursor
// to profileID. The profile is appended to the chain when absent so the switch
// stays inside the task's own chain. Returns false when profileID is already
// active.
func (d *DB) PromoteTaskLLMProfile(taskID, profileID int64, reason string) (bool, error) {
	if taskID <= 0 || profileID <= 0 {
		return false, fmt.Errorf("task id and profile id must be positive")
	}
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var active sql.NullInt64
	if err := tx.QueryRow(`SELECT active_llm_profile_id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&active); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, fmt.Errorf("task %d not found", taskID)
		}
		return false, err
	}
	if active.Valid && active.Int64 == profileID {
		return false, tx.Commit()
	}
	var exists int64
	if err := tx.QueryRow(`SELECT id FROM llm_profiles WHERE id=$1`, profileID).Scan(&exists); err != nil {
		return false, fmt.Errorf("LLM profile #%d is missing: %w", profileID, err)
	}
	var member int
	if err := tx.QueryRow(`SELECT count(*) FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2`, taskID, profileID).Scan(&member); err != nil {
		return false, err
	}
	if member == 0 {
		var pos int
		if err := tx.QueryRow(`SELECT COALESCE(max(position),-1)+1 FROM task_llm_profiles WHERE task_id=$1`, taskID).Scan(&pos); err != nil {
			return false, err
		}
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id, profile_id, position, status) VALUES ($1,$2,$3,'ready')`, taskID, profileID, pos); err != nil {
			return false, err
		}
	} else {
		reason = truncateUTF8(strings.TrimSpace(reason), 1000)
		if _, err := tx.Exec(`UPDATE task_llm_profiles SET status='ready', last_error=$3, exhausted_at=NULL
WHERE task_id=$1 AND profile_id=$2`, taskID, profileID, reason); err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec(`UPDATE tasks
SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1
WHERE id=$1`, taskID, profileID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

type taskExecutionModeKey struct{}

// WithTaskExecutionMode attaches the task's mode options to a run context so
// agent/worker/planner read the same cached decision without extra queries.
func WithTaskExecutionMode(ctx context.Context, rec *TaskExecutionMode) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	val := TaskExecutionMode{}
	if rec != nil {
		val = *rec
	}
	return context.WithValue(ctx, taskExecutionModeKey{}, val)
}

// TaskExecutionModeFrom returns the mode attached to ctx, or the zero value.
func TaskExecutionModeFrom(ctx context.Context) TaskExecutionMode {
	if ctx == nil {
		return TaskExecutionMode{}
	}
	v, _ := ctx.Value(taskExecutionModeKey{}).(TaskExecutionMode)
	if v.Mode == TaskModeFastCTF {
		v.Options.FastCTF = true
	}
	if v.Mode == TaskModeLean {
		v.Options.Lean = true
	}
	return v
}
