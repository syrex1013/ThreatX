package db

import "strings"

// Yield metrics join the llm_usage ledger to finding outcomes so model/profile
// choices and per-class verify rates are measured on verified findings, not on
// raw finding counts. Attribution is task-level: every profile that served a
// task is credited with that task's findings (profiles rotate within a task),
// which is exact for comparing pools over many tasks and approximate per task.

// ProfileYield is one LLM profile's task-attributed finding yield.
type ProfileYield struct {
	ProfileName           string `json:"profile_name"`
	Calls                 int64  `json:"calls"` // ok llm_usage rows
	Tokens                int64  `json:"tokens"`
	Findings              int64  `json:"findings"`                // distinct findings on tasks this profile served
	VerifiedFindings      int64  `json:"verified_findings"`       // verification_status = verified
	FalsePositiveFindings int64  `json:"false_positive_findings"` // verification_status = false_positive
}

// RoleYield is the same attribution by agent lane (planner/worker/...).
type RoleYield struct {
	Worker           string `json:"worker"`
	Calls            int64  `json:"calls"`
	VerifiedFindings int64  `json:"verified_findings"`
	Findings         int64  `json:"findings"`
}

// VulnClassYield counts outcomes per vulnerability class.
type VulnClassYield struct {
	VulnClass     string `json:"vulnclass"`
	Findings      int64  `json:"findings"`
	Verified      int64  `json:"verified"`
	Unverified    int64  `json:"unverified"`
	Blocked       int64  `json:"blocked"`
	NotAssessed   int64  `json:"not_assessed"`
	FalsePositive int64  `json:"false_positive"`
	Critical      int64  `json:"critical"`
	High          int64  `json:"high"`
}

// VerificationFunnel is the global verification state distribution.
type VerificationFunnel struct {
	Total         int64 `json:"total"`
	Verified      int64 `json:"verified"`
	Unverified    int64 `json:"unverified"`
	Blocked       int64 `json:"blocked"`
	NotAssessed   int64 `json:"not_assessed"`
	FalsePositive int64 `json:"false_positive"`
	WithBaseline  int64 `json:"with_baseline"` // findings having >=1 baseline-role traffic binding
}

const yieldByDimensionQuery = `
SELECT u.%[1]s AS dim,
       COUNT(*) FILTER (WHERE u.status='ok') AS calls,
       COALESCE(SUM(u.input_tokens+u.output_tokens+u.cache_read+u.cache_write),0) AS tokens,
       (SELECT COUNT(DISTINCT f.id) FROM findings f JOIN llm_usage u2 ON u2.task_id=f.task_id::text
         WHERE u2.%[1]s=u.%[1]s AND f.task_id IS NOT NULL) AS findings,
       (SELECT COUNT(DISTINCT f.id) FROM findings f JOIN llm_usage u2 ON u2.task_id=f.task_id::text
         WHERE u2.%[1]s=u.%[1]s AND COALESCE(f.verification_status,'unverified')='verified') AS verified,
       (SELECT COUNT(DISTINCT f.id) FROM findings f JOIN llm_usage u2 ON u2.task_id=f.task_id::text
         WHERE u2.%[1]s=u.%[1]s AND COALESCE(f.verification_status,'unverified')='false_positive') AS fps
FROM llm_usage u
WHERE u.%[1]s IS NOT NULL AND u.%[1]s <> ''
GROUP BY u.%[1]s
ORDER BY verified DESC, findings DESC, dim`

// YieldByProfile returns task-attributed verified yield per profile name.
func (d *DB) YieldByProfile() ([]ProfileYield, error) {
	rows, err := d.Query(fmtSprintf(yieldByDimensionQuery, "profile_name"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProfileYield{}
	for rows.Next() {
		var y ProfileYield
		if err := rows.Scan(&y.ProfileName, &y.Calls, &y.Tokens, &y.Findings, &y.VerifiedFindings, &y.FalsePositiveFindings); err != nil {
			return nil, err
		}
		out = append(out, y)
	}
	return out, rows.Err()
}

// YieldByRole returns task-attributed verified yield per agent lane.
func (d *DB) YieldByRole() ([]RoleYield, error) {
	rows, err := d.Query(fmtSprintf(yieldByDimensionQuery, "worker"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RoleYield{}
	for rows.Next() {
		var y RoleYield
		var tokens, fps int64
		if err := rows.Scan(&y.Worker, &y.Calls, &tokens, &y.Findings, &y.VerifiedFindings, &fps); err != nil {
			return nil, err
		}
		out = append(out, y)
	}
	return out, rows.Err()
}

// YieldByVulnClass counts verification outcomes per vulnerability class.
func (d *DB) YieldByVulnClass() ([]VulnClassYield, error) {
	rows, err := d.Query(`
SELECT COALESCE(vulnclass,'') AS vulnclass, COUNT(*) AS findings,
       COUNT(*) FILTER (WHERE COALESCE(verification_status,'unverified')='verified') AS verified,
       COUNT(*) FILTER (WHERE COALESCE(verification_status,'unverified')='unverified') AS unverified,
       COUNT(*) FILTER (WHERE COALESCE(verification_status,'unverified')='blocked') AS blocked,
       COUNT(*) FILTER (WHERE COALESCE(verification_status,'unverified')='not_assessed') AS not_assessed,
       COUNT(*) FILTER (WHERE COALESCE(verification_status,'unverified')='false_positive') AS false_positive,
       COUNT(*) FILTER (WHERE severity='critical') AS critical,
       COUNT(*) FILTER (WHERE severity='high') AS high
FROM findings
GROUP BY COALESCE(vulnclass,'')
ORDER BY verified DESC, findings DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VulnClassYield{}
	for rows.Next() {
		var y VulnClassYield
		if err := rows.Scan(&y.VulnClass, &y.Findings, &y.Verified, &y.Unverified, &y.Blocked, &y.NotAssessed, &y.FalsePositive, &y.Critical, &y.High); err != nil {
			return nil, err
		}
		out = append(out, y)
	}
	return out, rows.Err()
}

// VerificationFunnelStats returns the global verification distribution,
// including how many findings carry a baseline-role traffic binding.
func (d *DB) VerificationFunnelStats() (*VerificationFunnel, error) {
	var f VerificationFunnel
	err := d.QueryRow(`
SELECT COUNT(*),
       COUNT(*) FILTER (WHERE COALESCE(verification_status,'unverified')='verified'),
       COUNT(*) FILTER (WHERE COALESCE(verification_status,'unverified')='unverified'),
       COUNT(*) FILTER (WHERE COALESCE(verification_status,'unverified')='blocked'),
       COUNT(*) FILTER (WHERE COALESCE(verification_status,'unverified')='not_assessed'),
       COUNT(*) FILTER (WHERE COALESCE(verification_status,'unverified')='false_positive'),
       (SELECT COUNT(DISTINCT finding_id) FROM finding_traffic_bindings WHERE role='baseline')
FROM findings`).Scan(&f.Total, &f.Verified, &f.Unverified, &f.Blocked, &f.NotAssessed, &f.FalsePositive, &f.WithBaseline)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// fmtSprintf formats the dimension-parameterised yield query. The dimension is
// always one of two literals from this file, never caller input.
func fmtSprintf(format, dim string) string {
	return strings.ReplaceAll(format, "%[1]s", dim)
}
