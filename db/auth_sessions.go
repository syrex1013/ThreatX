package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Limits on capture-proxy auto-refreshing auth sessions.
const (
	MaxAuthSessions        = 50
	MaxEnabledAuthSessions = 20
)

var (
	ErrAuthSessionLimit        = errors.New("the limit of 50 auth sessions is reached")
	ErrAuthSessionEnabledLimit = errors.New("the limit of 20 enabled auth sessions is reached")
)

// AuthSession is one row of traffic_auth_sessions. Refresh is the operator's
// refresh spec (sealed at rest); Statuses are the response codes counted as
// auth failures. This layer stores rows; validation belongs to the caller.
type AuthSession struct {
	ID              int64
	Name            string
	Enabled         bool
	Host            string
	Statuses        []int
	WindowSeconds   int
	Threshold       int
	CooldownSeconds int
	TimeoutSeconds  int
	Refresh         json.RawMessage
	Note            string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

const authSessionCols = `id, name, enabled, host, statuses::text, window_seconds, threshold, cooldown_seconds, timeout_seconds, refresh::text, note, created_at, updated_at`

func scanAuthSession(row interface{ Scan(...any) error }) (AuthSession, error) {
	var a AuthSession
	var statuses, refresh string
	err := row.Scan(&a.ID, &a.Name, &a.Enabled, &a.Host, &statuses, &a.WindowSeconds, &a.Threshold,
		&a.CooldownSeconds, &a.TimeoutSeconds, &refresh, &a.Note, &a.CreatedAt, &a.UpdatedAt)
	if err == nil {
		if jerr := json.Unmarshal([]byte(statuses), &a.Statuses); jerr != nil {
			err = jerr
		}
	}
	if err == nil {
		refresh, err = openSecret(colAuthSessionRefresh, refresh)
	}
	a.Refresh = json.RawMessage(refresh)
	return a, err
}

func sealAuthSession(a AuthSession) (statuses, refresh string, err error) {
	if len(a.Statuses) == 0 {
		a.Statuses = []int{401, 403}
	}
	raw, err := json.Marshal(a.Statuses)
	if err != nil {
		return "", "", err
	}
	if len(a.Refresh) == 0 {
		a.Refresh = json.RawMessage(`{}`)
	}
	refresh, err = sealSecret(colAuthSessionRefresh, string(a.Refresh))
	return string(raw), refresh, err
}

// ListAuthSessions returns every session ordered by id.
func (d *DB) ListAuthSessions() ([]AuthSession, error) {
	rows, err := d.Query(`SELECT ` + authSessionCols + ` FROM traffic_auth_sessions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuthSession
	for rows.Next() {
		a, err := scanAuthSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetAuthSession returns one session, sql.ErrNoRows when it does not exist.
func (d *DB) GetAuthSession(id int64) (AuthSession, error) {
	return scanAuthSession(d.QueryRow(`SELECT `+authSessionCols+` FROM traffic_auth_sessions WHERE id=$1`, id))
}

func (d *DB) authSessionTx(fn func(tx *sql.Tx) error) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`LOCK TABLE traffic_auth_sessions IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func authSessionEnabledRoom(tx *sql.Tx, id int64) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM traffic_auth_sessions WHERE enabled AND id<>$1`, id).Scan(&n); err != nil {
		return err
	}
	if n >= MaxEnabledAuthSessions {
		return ErrAuthSessionEnabledLimit
	}
	return nil
}

// CreateAuthSession inserts a session. A session is always created disabled,
// whatever a.Enabled says. It fails with ErrAuthSessionLimit at the limit.
func (d *DB) CreateAuthSession(a AuthSession) (out AuthSession, err error) {
	a.Enabled = false
	statuses, refresh, err := sealAuthSession(a)
	if err != nil {
		return out, err
	}
	err = d.authSessionTx(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM traffic_auth_sessions`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxAuthSessions {
			return ErrAuthSessionLimit
		}
		out, err = scanAuthSession(tx.QueryRow(`
INSERT INTO traffic_auth_sessions(name, enabled, host, statuses, window_seconds, threshold, cooldown_seconds, timeout_seconds, refresh, note)
VALUES ($1, false, $2, $3::jsonb, $4, $5, $6, $7, $8::jsonb, $9)
RETURNING `+authSessionCols, a.Name, a.Host, statuses, a.WindowSeconds, a.Threshold, a.CooldownSeconds, a.TimeoutSeconds, refresh, a.Note))
		return err
	})
	return out, err
}

// UpdateAuthSession replaces the editable fields of session id with what edit
// returns for the stored row. edit runs inside the transaction, so it can keep
// a stored refresh spec the caller did not send; its error aborts the update.
// sql.ErrNoRows when the session does not exist.
func (d *DB) UpdateAuthSession(id int64, edit func(stored AuthSession) (AuthSession, error)) (out AuthSession, err error) {
	err = d.authSessionTx(func(tx *sql.Tx) error {
		stored, err := scanAuthSession(tx.QueryRow(`SELECT `+authSessionCols+` FROM traffic_auth_sessions WHERE id=$1`, id))
		if err != nil {
			return err
		}
		next, err := edit(stored)
		if err != nil {
			return err
		}
		if next.Enabled && !stored.Enabled {
			if err := authSessionEnabledRoom(tx, id); err != nil {
				return err
			}
		}
		statuses, refresh, err := sealAuthSession(next)
		if err != nil {
			return err
		}
		out, err = scanAuthSession(tx.QueryRow(`
UPDATE traffic_auth_sessions
   SET name=$2, enabled=$3, host=$4, statuses=$5::jsonb, window_seconds=$6, threshold=$7,
       cooldown_seconds=$8, timeout_seconds=$9, refresh=$10::jsonb, note=$11
 WHERE id=$1
RETURNING `+authSessionCols, id, next.Name, next.Enabled, next.Host, statuses, next.WindowSeconds,
			next.Threshold, next.CooldownSeconds, next.TimeoutSeconds, refresh, next.Note))
		return err
	})
	return out, err
}

// ToggleAuthSession sets the enabled state of a session. sql.ErrNoRows when it
// does not exist, ErrAuthSessionEnabledLimit at the limit.
func (d *DB) ToggleAuthSession(id int64, enabled bool) error {
	return d.authSessionTx(func(tx *sql.Tx) error {
		if enabled {
			if err := authSessionEnabledRoom(tx, id); err != nil {
				return err
			}
		}
		return oneRow(tx.Exec(`UPDATE traffic_auth_sessions SET enabled=$2 WHERE id=$1`, id, enabled))
	})
}

// DeleteAuthSession removes a session, sql.ErrNoRows when it does not exist.
func (d *DB) DeleteAuthSession(id int64) error {
	return oneRow(d.Exec(`DELETE FROM traffic_auth_sessions WHERE id=$1`, id))
}
