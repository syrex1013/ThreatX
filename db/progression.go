package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// ProgressionStage is the deterministic, evidence-gated task progression stage.
const (
	StageDiscovery    = "discovery"
	StageValidation   = "validation"
	StageVerification = "verification"
	StageImpact       = "impact"
)

// ProgressionState is the computed progression ladder state for one task.
type ProgressionState struct {
	TaskID          int64          `json:"task_id"`
	ExplorationID   int64          `json:"exploration_id"`
	Stage           string         `json:"stage"`
	NextStage       string         `json:"next_stage,omitempty"`
	NextRequirement string         `json:"next_requirement"`
	Evidence        map[string]any `json:"evidence"`
	ComputedAt      time.Time      `json:"computed_at"`
}

func progressionNext(stage string) (next, requirement string) {
	switch stage {
	case StageDiscovery:
		return StageValidation, "anchor a live surface and a route/auth model (anchored assets/scope + route_catalog/auth checks)"
	case StageValidation:
		return StageVerification, "obtain at least one server-verified deterministic verifier confirmation or traffic-bound finding"
	case StageVerification:
		return StageImpact, "confirm a goal-aligned verified proof or completed chain (goal met + verified traffic-bound finding)"
	}
	return "", "impact stage reached: maintain verified proofs and regression checks"
}

// ComputeProgression derives the task's stage from server-verified artifacts
// only (never free-text agent claims).
func (d *DB) ComputeProgression(ctx context.Context, taskID int64) (*ProgressionState, error) {
	if d == nil || taskID <= 0 {
		return nil, sql.ErrNoRows
	}
	var expID int64
	if err := d.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&expID); err != nil {
		return nil, err
	}
	st := &ProgressionState{TaskID: taskID, ExplorationID: expID, Evidence: map[string]any{}, ComputedAt: time.Now().UTC()}
	var anchors, routes, authChecks, authRoles, coveredAssets int
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_anchors a JOIN exploration_nodes n ON n.id=a.node_id WHERE n.exploration_id=$1`, expID).Scan(&anchors)
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM route_catalog WHERE task_id=$1`, taskID).Scan(&routes)
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM task_auth_checks WHERE task_id=$1`, taskID).Scan(&authChecks)
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM task_auth_roles WHERE task_id=$1`, taskID).Scan(&authRoles)
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&coveredAssets)
	surfaceAnchored := anchors > 0 || coveredAssets > 0
	routeAuthModel := routes > 0 || authChecks > 0 || authRoles > 0
	validation := surfaceAnchored && routeAuthModel
	st.Evidence["anchors"] = anchors
	st.Evidence["task_scope_assets"] = coveredAssets
	st.Evidence["routes"] = routes
	st.Evidence["auth_checks"] = authChecks
	st.Evidence["auth_roles"] = authRoles
	st.Evidence["surface_anchored"] = surfaceAnchored
	st.Evidence["route_auth_model"] = routeAuthModel

	var verifiedFindings, boundFindings, goalsMet, completedChains int
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE task_id=$1 AND verification_status='verified'`, taskID).Scan(&verifiedFindings)
	_ = d.QueryRowContext(ctx, `SELECT COUNT(DISTINCT f.id) FROM findings f
		JOIN finding_traffic_bindings b ON b.finding_id=f.id
		WHERE f.task_id=$1 AND b.role IN ('proof','verification')
		  AND LOWER(COALESCE(f.status,'')) NOT IN ('false_positive','duplicate','ignored')`, taskID).Scan(&boundFindings)
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='met'`, expID).Scan(&goalsMet)
	_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM chain_runs WHERE task_id=$1 AND LOWER(status) IN ('completed','complete','done','verified')`, taskID).Scan(&completedChains)
	verification := verifiedFindings > 0 || boundFindings > 0
	impact := goalsMet > 0 && (verifiedFindings > 0 || boundFindings > 0 || completedChains > 0)
	st.Evidence["verified_findings"] = verifiedFindings
	st.Evidence["traffic_bound_findings"] = boundFindings
	st.Evidence["goals_met"] = goalsMet
	st.Evidence["completed_chains"] = completedChains
	switch {
	case impact:
		st.Stage = StageImpact
	case verification:
		st.Stage = StageVerification
	case validation:
		st.Stage = StageValidation
	default:
		st.Stage = StageDiscovery
	}
	st.NextStage, st.NextRequirement = progressionNext(st.Stage)
	return st, nil
}

// ReopenGoalsDependingOnNode reopens met goals whose only proof is nodeID. It
// is used on finding dismissal/false_positive and retest-confirmed fixed.
func (d *DB) ReopenGoalsDependingOnNode(ctx context.Context, nodeID int64, reason string) (int64, error) {
	if d == nil || nodeID <= 0 {
		return 0, nil
	}
	res, err := d.ExecContext(ctx, `
		UPDATE exploration_nodes g
		SET state = 'open', blocked_reason = NULL, content_version = content_version + 1
		FROM exploration_edges e
		WHERE e.src_id = $1 AND e.rel = $2 AND g.id = e.dst_id
		  AND g.kind = $3 AND g.state = 'met'
		  AND NOT EXISTS (
			SELECT 1 FROM exploration_edges pe
			JOIN exploration_nodes src ON src.id = pe.src_id
			WHERE pe.dst_id = g.id AND pe.rel = $2 AND src.id <> $1
			  AND (
				(src.kind = $4 AND EXISTS (
					SELECT 1 FROM findings f WHERE f.node_id = src.id
					  AND NOT (LOWER(BTRIM(f.status)) = ANY($6::text[]))
				))
				OR (src.kind = $5
					AND LOWER(BTRIM(COALESCE(src.payload->>'confidence',''))) = 'observed'
					AND LOWER(BTRIM(COALESCE(src.payload->>'source',''))) <> 'target_response'
					AND LOWER(BTRIM(COALESCE(src.payload->>'provenance',''))) <> 'unverified')
			  )
		  )`,
		nodeID, RelProves, KindGoal, KindFinding, KindFact, GoalInvalidatingFindingStatuses)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		// Keep an auditable fact on the exploration graph so the planner sees why.
		var expID int64
		if err := d.QueryRowContext(ctx, `SELECT exploration_id FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&expID); err == nil && expID > 0 {
			payload := map[string]any{
				"summary":    "Progression regression: reopened goal(s) whose sole proof was node #" + itoa64Prog(nodeID) + " (" + strings.TrimSpace(reason) + ")",
				"source":     "system",
				"confidence": "observed",
				"regression": true,
			}
			raw, _ := json.Marshal(payload)
			_, _ = d.ExecContext(ctx, `INSERT INTO exploration_nodes(exploration_id, kind, payload, state, origin) VALUES($1,'fact',$2,'confirmed','system')`, expID, string(raw))
		}
	}
	return n, nil
}

func itoa64Prog(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [24]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// ReopenGoalsForFinding resolves findingID to its exploration node and reopens
// goals that depended solely on it.
func (d *DB) ReopenGoalsForFinding(ctx context.Context, findingID int64, reason string) (int64, bool, error) {
	if d == nil || findingID <= 0 {
		return 0, false, nil
	}
	var nodeID sql.NullInt64
	err := d.QueryRowContext(ctx, `SELECT node_id FROM findings WHERE id=$1`, findingID).Scan(&nodeID)
	if err != nil {
		if err == sql.ErrNoRows {
			return 0, false, nil
		}
		return 0, false, err
	}
	if !nodeID.Valid || nodeID.Int64 <= 0 {
		return 0, true, nil
	}
	n, err := d.ReopenGoalsDependingOnNode(ctx, nodeID.Int64, reason)
	return n, true, err
}
