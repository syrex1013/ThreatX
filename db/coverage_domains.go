package db

import (
	"encoding/json"
	"fmt"
	"strings"
)

// DefaultCoverageDomains is the fixed nine-domain vulnerability taxonomy the
// coverage matrix maps free text onto. Reuse of the platform's existing
// vocabulary (sqli, xss, idor, ssrf, rce, lfi, xxe, csrf, upload).
var DefaultCoverageDomains = []string{
	"sqli", "xss", "idor", "ssrf", "rce", "lfi", "xxe", "csrf", "upload",
}

// CoverageDomainRow is one persisted matrix cell.
type CoverageDomainRow struct {
	TaskID   int64    `json:"task_id"`
	AssetID  int64    `json:"asset_id"`
	Domain   string   `json:"domain"`
	Facts    []string `json:"facts"`
	Evidence []string `json:"evidence"`
}

// UpsertCoverageDomain merges one domain cell for a task/asset.
func (s *AssetStore) UpsertCoverageDomain(taskID, assetID int64, domain string, facts, evidence []string) error {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if taskID <= 0 || domain == "" {
		return fmt.Errorf("coverage domain: task and domain are required")
	}
	f, _ := json.Marshal(facts)
	e, _ := json.Marshal(evidence)
	_, err := s.db.Exec(`INSERT INTO coverage_domains(task_id, asset_id, domain, facts, evidence, updated_at)
		VALUES ($1,$2,$3,$4,$5,now())
		ON CONFLICT (task_id, asset_id, domain) DO UPDATE SET facts=EXCLUDED.facts, evidence=EXCLUDED.evidence, updated_at=now()`,
		taskID, assetID, domain, f, e)
	return err
}

// ListCoverageDomains returns all cells for one task, ordered by domain.
func (s *AssetStore) ListCoverageDomains(taskID int64) ([]CoverageDomainRow, error) {
	rows, err := s.db.Query(`SELECT task_id, asset_id, domain, facts, evidence
		FROM coverage_domains WHERE task_id=$1 ORDER BY domain, asset_id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CoverageDomainRow
	for rows.Next() {
		var r CoverageDomainRow
		var f, e []byte
		if err := rows.Scan(&r.TaskID, &r.AssetID, &r.Domain, &f, &e); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(f, &r.Facts)
		_ = json.Unmarshal(e, &r.Evidence)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []CoverageDomainRow{}
	}
	return out, nil
}

// MissingCoverageDomains returns the domains in allDomains that have no cell
// for the task/asset. Absence is returned, never treated as coverage.
func (s *AssetStore) MissingCoverageDomains(taskID, assetID int64, allDomains []string) ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT domain FROM coverage_domains WHERE task_id=$1 AND asset_id=$2`, taskID, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		seen[strings.ToLower(strings.TrimSpace(d))] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var missing []string
	for _, d := range allDomains {
		if !seen[strings.ToLower(strings.TrimSpace(d))] {
			missing = append(missing, d)
		}
	}
	return missing, nil
}
