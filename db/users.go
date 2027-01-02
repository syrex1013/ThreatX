package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Roles for user accounts and API tokens.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleReadonly = "readonly"
)

// ValidRole reports whether r is a known RBAC role.
func ValidRole(r string) bool {
	switch r {
	case RoleAdmin, RoleOperator, RoleReadonly:
		return true
	}
	return false
}

// User is an additional console account stored in the users table.
type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	Disabled     bool      `json:"disabled"`
	TokenVersion int64     `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// APIToken is a revocable bearer credential bound to a user.
type APIToken struct {
	ID         int64      `json:"id"`
	UserID     int64      `json:"user_id"`
	Username   string     `json:"username,omitempty"`
	Name       string     `json:"name"`
	TokenHash  string     `json:"-"`
	Role       string     `json:"role"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// AuditEvent is one global operator audit row.
type AuditEvent struct {
	ID     int64           `json:"id"`
	TS     time.Time       `json:"ts"`
	Actor  string          `json:"actor"`
	Role   string          `json:"role"`
	Action string          `json:"action"`
	Target string          `json:"target"`
	Detail json.RawMessage `json:"detail"`
}

func (d *DB) CreateUser(username, passwordHash, role string) (*User, error) {
	if !ValidRole(role) {
		return nil, errors.New("invalid role")
	}
	var u User
	err := d.QueryRow(`INSERT INTO users(username, password_hash, role) VALUES($1,$2,$3)
		RETURNING id, username, password_hash, role, disabled, token_version, created_at, updated_at`,
		username, passwordHash, role).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (d *DB) ListUsers() ([]User, error) {
	rows, err := d.Query(`SELECT id, username, password_hash, role, disabled, token_version, created_at, updated_at FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (d *DB) UserByUsername(username string) (*User, error) {
	var u User
	err := d.QueryRow(`SELECT id, username, password_hash, role, disabled, token_version, created_at, updated_at FROM users WHERE username=$1`, username).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (d *DB) UserByID(id int64) (*User, error) {
	var u User
	err := d.QueryRow(`SELECT id, username, password_hash, role, disabled, token_version, created_at, updated_at FROM users WHERE id=$1`, id).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (d *DB) UpdateUserRole(id int64, role string) error {
	if !ValidRole(role) {
		return errors.New("invalid role")
	}
	res, err := d.Exec(`UPDATE users SET role=$2, updated_at=now() WHERE id=$1`, id, role)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (d *DB) SetUserDisabled(id int64, disabled bool) error {
	res, err := d.Exec(`UPDATE users SET disabled=$2, updated_at=now() WHERE id=$1`, id, disabled)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SetUserPassword updates a user's bcrypt hash and rotates token_version so
// previously issued user JWTs stop working.
func (d *DB) SetUserPassword(id int64, passwordHash string) error {
	res, err := d.Exec(`UPDATE users SET password_hash=$2, token_version=token_version+1, updated_at=now() WHERE id=$1`, id, passwordHash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (d *DB) DeleteUser(id int64) error {
	res, err := d.Exec(`DELETE FROM users WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (d *DB) CountEnabledAdmins() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM users WHERE role='admin' AND disabled=false`).Scan(&n)
	return n, err
}

func (d *DB) CreateAPIToken(userID int64, name, tokenHash, role string, expiresAt *time.Time) (*APIToken, error) {
	if !ValidRole(role) {
		return nil, errors.New("invalid role")
	}
	var t APIToken
	err := d.QueryRow(`INSERT INTO api_tokens(user_id, name, token_hash, role, expires_at)
		VALUES($1,$2,$3,$4,$5)
		RETURNING id, user_id, name, token_hash, role, expires_at, revoked_at, last_used_at, created_at`,
		userID, name, tokenHash, role, expiresAt).
		Scan(&t.ID, &t.UserID, &t.Name, &t.TokenHash, &t.Role, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (d *DB) ListAPITokens() ([]APIToken, error) {
	rows, err := d.Query(`SELECT t.id, t.user_id, COALESCE(u.username,''), t.name, t.role, t.expires_at, t.revoked_at, t.last_used_at, t.created_at
		FROM api_tokens t LEFT JOIN users u ON u.id=t.user_id ORDER BY t.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.UserID, &t.Username, &t.Name, &t.Role, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) RevokeAPIToken(id int64) error {
	res, err := d.Exec(`UPDATE api_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// LookupAPIToken returns the active token and its owner for a token hash. A
// revoked/expired token or a disabled owner is not returned.
func (d *DB) LookupAPIToken(tokenHash string) (*APIToken, *User, error) {
	var t APIToken
	var u User
	err := d.QueryRow(`SELECT t.id, t.user_id, t.name, t.token_hash, t.role, t.expires_at, t.revoked_at, t.last_used_at, t.created_at,
		u.id, u.username, u.password_hash, u.role, u.disabled, u.token_version, u.created_at, u.updated_at
		FROM api_tokens t JOIN users u ON u.id=t.user_id
		WHERE t.token_hash=$1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now()) AND u.disabled=false`, tokenHash).
		Scan(&t.ID, &t.UserID, &t.Name, &t.TokenHash, &t.Role, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.CreatedAt,
			&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	_, _ = d.Exec(`UPDATE api_tokens SET last_used_at=now() WHERE id=$1`, t.ID)
	return &t, &u, nil
}

func (d *DB) RecordAudit(e AuditEvent) error {
	if e.Detail == nil || len(e.Detail) == 0 {
		e.Detail = json.RawMessage(`{}`)
	}
	_, err := d.Exec(`INSERT INTO audit_events(actor, role, action, target, detail) VALUES($1,$2,$3,$4,$5)`,
		e.Actor, e.Role, e.Action, e.Target, e.Detail)
	return err
}

func (d *DB) ListAuditEvents(limit int, beforeID int64) ([]AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, ts, actor, role, action, target, detail FROM audit_events
		WHERE ($2 <= 0 OR id < $2) ORDER BY id DESC LIMIT $1`, limit, beforeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		var detail []byte
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Role, &e.Action, &e.Target, &detail); err != nil {
			return nil, err
		}
		if len(detail) == 0 {
			detail = []byte(`{}`)
		}
		e.Detail = json.RawMessage(detail)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// NormalizeUsername trims and validates a username.
func NormalizeUsername(raw string) (string, bool) {
	u := strings.TrimSpace(raw)
	if len(u) < 3 || len(u) > 64 {
		return "", false
	}
	for _, r := range u {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-'
		if !ok {
			return "", false
		}
	}
	return u, true
}

// UserByOIDCSubject finds a user provisioned by an OIDC subject.
func (d *DB) UserByOIDCSubject(sub string) (*User, error) {
	var u User
	err := d.QueryRow(`SELECT id, username, password_hash, role, disabled, token_version, created_at, updated_at FROM users WHERE oidc_subject=$1`, sub).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// CreateOIDCUser provisions a users-table account for an OIDC subject.
func (d *DB) CreateOIDCUser(username, email, subject, role string) (*User, error) {
	if !ValidRole(role) {
		return nil, errors.New("invalid role")
	}
	var u User
	err := d.QueryRow(`INSERT INTO users(username, password_hash, role, email, oidc_subject)
		VALUES($1, '!', $2, $3, $4)
		RETURNING id, username, password_hash, role, disabled, token_version, created_at, updated_at`,
		username, role, email, subject).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// UserEngagementScope reports whether the user is engagement-restricted and
// which engagement ids are allowed. Administrators are always unrestricted.
func (d *DB) UserEngagementScope(userID int64) (restricted bool, ids []int64, err error) {
	if err := d.QueryRow(`SELECT engagement_restricted FROM users WHERE id=$1`, userID).Scan(&restricted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil, nil
		}
		return false, nil, err
	}
	if !restricted {
		return false, nil, nil
	}
	rows, err := d.Query(`SELECT engagement_id FROM user_engagements WHERE user_id=$1 ORDER BY engagement_id`, userID)
	if err != nil {
		return true, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return true, nil, err
		}
		ids = append(ids, id)
	}
	return true, ids, rows.Err()
}

// SetUserEngagementScope replaces a user's engagement restriction.
func (d *DB) SetUserEngagementScope(userID int64, restricted bool, ids []int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET engagement_restricted=$2, updated_at=now() WHERE id=$1`, userID, restricted)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	if _, err := tx.Exec(`DELETE FROM user_engagements WHERE user_id=$1`, userID); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.Exec(`INSERT INTO user_engagements(user_id, engagement_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, userID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
