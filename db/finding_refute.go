package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// A negative (dead-end) fact can refute an unverified finding only when they
// name the same vuln family on the same asset. These aliases map vulnclass
// spellings (normalized: lowercase, non-alphanumeric -> underscore) to their
// family key.
var vulnFamilyAliases = map[string]string{
	"cmdi":                 "command_injection",
	"command_injection":    "command_injection",
	"os_command_injection": "command_injection",
	"rce":                  "command_injection",
	"sql_injection":        "sqli",
	"sqli":                 "sqli",
	"xss":                  "xss",
	"xxs":                  "xss",
	"cross_site_scripting": "xss",
	"ssrf":                 "ssrf",
	"server_side_request_forgery": "ssrf",
	"lfi":                  "lfi",
	"local_file_inclusion": "lfi",
	"path_traversal":       "lfi",
	"idor":                 "idor",
	"open_redirect":        "open_redirect",
	"ssti":                 "ssti",
	"xxe":                  "xxe",
	"csrf":                 "csrf",
}

// normalizeVulnToken lowercases and maps every non-alphanumeric run to "_",
// so "command-injection", "Command Injection" and "cmdi:" all normalize to
// their underscore token.
func normalizeVulnToken(s string) string {
	var b strings.Builder
	prev := byte('_')
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
			alnum = true
		}
		if alnum {
			b.WriteByte(c)
			prev = c
			continue
		}
		if prev != '_' {
			b.WriteByte('_')
			prev = '_'
		}
	}
	return strings.Trim(b.String(), "_")
}

// findingFamily resolves a vulnclass to its family token. Unknown classes map
// to their own normalized token, which the fact text must then match exactly.
func findingFamily(vulnclass string) string {
	if fam, ok := vulnFamilyAliases[normalizeVulnToken(vulnclass)]; ok {
		return fam
	}
	return normalizeVulnToken(vulnclass)
}

// containsToken reports whether token appears as a whole word in the
// normalized text ("forced" must not match "rce").
func containsToken(text, token string) bool {
	if token == "" {
		return false
	}
	return strings.Contains("_"+text+"_", "_"+token+"_")
}

// refutesVulnClass reports whether factTextNorm (already normalized) names the
// finding's vuln family or class.
func refutesVulnClass(factTextNorm, vulnclass string) bool {
	if factTextNorm == "" {
		return false
	}
	fam := findingFamily(vulnclass)
	if fam == "" {
		return false
	}
	if containsToken(factTextNorm, fam) {
		return true
	}
	for alias, f := range vulnFamilyAliases {
		if f == fam && containsToken(factTextNorm, alias) {
			return true
		}
	}
	return false
}

func overlapsAsset(a, b []int64) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

const restoreCappedSeveritySQL = `UPDATE findings SET severity = CASE WHEN severity_capped_from <> '' THEN severity_capped_from ELSE severity END, severity_capped_from = '' WHERE id = $1`

// restoreCappedSeverity reapplies the model-reported severity once a finding
// verifies at POE L3: the registration cap is undone exactly when real
// evidence justifies the original claim.
func (d *DB) restoreCappedSeverity(findingID int64) error {
	_, err := d.Exec(restoreCappedSeveritySQL, findingID)
	return err
}

func restoreCappedSeverityTx(tx *sql.Tx, findingID int64) error {
	_, err := tx.Exec(restoreCappedSeveritySQL, findingID)
	return err
}

// RefuteFindingsByDeadEnd marks open, never-verified findings as false
// positives when a negative fact contradicts them on the same asset: the
// fact's asset anchors must overlap the finding's assets and the finding's
// vuln class must be named in the fact text. The human disposition
// (findings.status) is untouched; counterevidence records the fact id.
// Returns the refuted finding ids.
func (s *ExplorationStore) RefuteFindingsByDeadEnd(factID int64, anchors []int64, factText string) ([]int64, error) {
	if s == nil || s.db == nil || factID <= 0 || len(anchors) == 0 {
		return nil, nil
	}
	if strings.TrimSpace(factText) == "" {
		return nil, nil
	}
	factTextNorm := normalizeVulnToken(factText)
	rows, err := s.db.Query(`
SELECT f.id, f.vulnclass, COALESCE(f.asset_ids, '[]'::jsonb)
FROM findings f
JOIN tasks t ON t.id = f.task_id
WHERE t.exploration_id = $1
  AND f.status IN ('pending', 'in_progress')
  AND COALESCE(f.verification_status, '') NOT IN ('verified', 'false_positive')`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var refuted []int64
	for rows.Next() {
		var id int64
		var vulnclass string
		var raw []byte
		if err := rows.Scan(&id, &vulnclass, &raw); err != nil {
			return nil, err
		}
		var ids []int64
		if err := json.Unmarshal(raw, &ids); err != nil {
			continue // malformed asset_ids: skip, never block the fact write
		}
		if overlapsAsset(ids, anchors) && refutesVulnClass(factTextNorm, vulnclass) {
			refuted = append(refuted, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range refuted {
		counter := fmt.Sprintf("refuted by dead-end fact #%d: %s", factID, truncateRunes(factText, 240))
		note := fmt.Sprintf("auto-refuted by dead-end fact #%d", factID)
		if _, err := s.db.Exec(`
UPDATE findings SET
  verification_status = 'false_positive',
  verification_note = $2,
  counterevidence = CASE WHEN COALESCE(counterevidence, '') = '' THEN $3 ELSE counterevidence || E'\n' || $3 END
WHERE id = $1`, id, note, counter); err != nil {
			return refuted, err
		}
	}
	return refuted, nil
}
