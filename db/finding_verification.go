package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Machine-checked verification state of a finding (S1). Kept apart from
// findings.status, which is the human disposition. Values are validated here
// (server-side), not by a CHECK constraint, like the other findings columns.
const (
	VerificationVerified      = "verified"
	VerificationUnverified    = "unverified"
	VerificationBlocked       = "blocked"
	VerificationNotAssessed   = "not_assessed"
	VerificationFalsePositive = "false_positive"
)

// ValidVerificationStatus reports whether s is a known verification state.
func ValidVerificationStatus(s string) bool {
	switch s {
	case VerificationVerified, VerificationUnverified, VerificationBlocked,
		VerificationNotAssessed, VerificationFalsePositive:
		return true
	}
	return false
}

// SetFindingVerification records the verification state, POE level and note on
// the standalone findings row. It does not touch status, report or evidence.
func (d *DB) SetFindingVerification(findingID int64, status string, poe int, note string) error {
	if !ValidVerificationStatus(status) {
		return fmt.Errorf("invalid verification status %q", status)
	}
	if poe < 0 || poe > 4 {
		return fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	res, err := d.Exec(`UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1`,
		findingID, status, poe, note)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	// Verified at POE L3 (or above) restores the model-reported severity that
	// the registration cap set aside (db/finding_traffic.go).
	if status == VerificationVerified && poe >= 3 {
		return d.restoreCappedSeverity(findingID)
	}
	return nil
}

// SetFindingCounterevidence records the counterevidence text on the finding row
// (the column existed for report_finding, but had no standalone writer).
func (d *DB) SetFindingCounterevidence(findingID int64, text string) error {
	res, err := d.Exec(`UPDATE findings SET counterevidence=$2 WHERE id=$1`, findingID, strings.TrimSpace(text))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

// FindingVerificationForNode resolves a finding node to its finding ID and
// machine verification_status. status is "" when no finding row backs the node.
func (s *ExplorationStore) FindingVerificationForNode(nodeID int64) (findingID int64, status string, err error) {
	if s == nil || s.db == nil {
		return 0, "", fmt.Errorf("exploration store is unavailable")
	}
	err = s.db.QueryRow(`SELECT id, COALESCE(verification_status,'') FROM findings WHERE node_id=$1`, nodeID).Scan(&findingID, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	return findingID, status, err
}

// SetFindingVerifierTrace stores the deterministic verifier trace JSON for a
// finding (used by poc-bundle export and retests).
func (d *DB) SetFindingVerifierTrace(findingID int64, trace any) error {
	raw, err := json.Marshal(trace)
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE findings SET verifier_trace=$2::jsonb WHERE id=$1`, findingID, string(raw))
	return err
}

// GetFindingVerifierTrace reads the stored verifier trace into dst.
func (d *DB) GetFindingVerifierTrace(findingID int64, dst any) error {
	var raw []byte
	if err := d.QueryRow(`SELECT COALESCE(verifier_trace,'{}'::jsonb) FROM findings WHERE id=$1`, findingID).Scan(&raw); err != nil {
		return err
	}
	if len(raw) == 0 || dst == nil {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

// GetFindingVerifierTraceRaw returns the stored trace as raw JSON bytes.
func (d *DB) GetFindingVerifierTraceRaw(findingID int64) ([]byte, error) {
	var raw []byte
	if err := d.QueryRow(`SELECT COALESCE(verifier_trace,'{}'::jsonb) FROM findings WHERE id=$1`, findingID).Scan(&raw); err != nil {
		return nil, err
	}
	return raw, nil
}
