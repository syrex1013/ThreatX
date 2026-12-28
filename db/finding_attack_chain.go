package db

import (
	"database/sql"
	"errors"
)

// Auto attack-chain continuation provenance. One row per (finding, template,
// step): the UNIQUE constraint is the deduplication key, so a repeated
// confirmation of the same finding claims each step at most once.

// ReserveFindingAttackChainStep claims one chain step before its intent exists,
// refusing once the finding already holds maxSteps claims. fresh is false when
// an earlier confirmation already claimed that step or the cap was reached.
func (d *DB) ReserveFindingAttackChainStep(findingID int64, template string, step, maxSteps int) (reservationID int64, fresh bool, err error) {
	err = d.QueryRow(`INSERT INTO finding_attack_chains(finding_id, template, step)
		SELECT $1,$2,$3 WHERE (SELECT count(*) FROM finding_attack_chains WHERE finding_id=$1) < $4
		ON CONFLICT (finding_id, template, step) DO NOTHING RETURNING id`,
		findingID, template, step, maxSteps).Scan(&reservationID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return reservationID, true, nil
}

// AttachFindingAttackChainIntent records the spawned intent on its reservation.
func (d *DB) AttachFindingAttackChainIntent(reservationID, intentID int64) error {
	_, err := d.Exec(`UPDATE finding_attack_chains SET intent_id=$2 WHERE id=$1`, reservationID, intentID)
	return err
}

// ReleaseFindingAttackChainStep drops a claim whose intent was rolled back, so a
// later confirmation may retry that step. An attached claim is never released.
func (d *DB) ReleaseFindingAttackChainStep(reservationID int64) error {
	_, err := d.Exec(`DELETE FROM finding_attack_chains WHERE id=$1 AND intent_id IS NULL`, reservationID)
	return err
}
