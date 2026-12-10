package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Engagement is a row in the engagements table with linked company ids.
type Engagement struct {
	ID                int64   `json:"id"`
	Name              string  `json:"name"`
	Description       string  `json:"description"`
	Status            string  `json:"status"`              // "active" | "archived"
	HackerOneUsername string  `json:"hackerone_username"`  // HackerOne profile username for program test-account naming; "" = unset
	StartsOn          *string `json:"starts_on,omitempty"` // YYYY-MM-DD
	EndsOn            *string `json:"ends_on,omitempty"`
	CompanyIDs        []int64 `json:"company_ids"`
	CreatedAt         string  `json:"created_at"`
	UpdatedAt         string  `json:"updated_at"`
}

// EngagementSummary extends Engagement with membership counts.
type EngagementSummary struct {
	Engagement
	TaskCount    int `json:"task_count"`
	CompanyCount int `json:"company_count"`
}

// EngagementStore operates on engagements + engagement_companies.
type EngagementStore struct{ db *DB }

var (
	ErrEngagementNotFound = errors.New("engagement not found")
	ErrEngagementInvalid  = errors.New("invalid engagement")
)

// Engagements returns the engagement store.
func (d *DB) Engagements() *EngagementStore { return &EngagementStore{db: d} }

func normalizeEngagementStatus(status string, allowEmptyDefault bool) (string, error) {
	status = strings.TrimSpace(status)
	if status == "" {
		if allowEmptyDefault {
			return "active", nil
		}
		return "", fmt.Errorf("%w: status must be active or archived", ErrEngagementInvalid)
	}
	if status != "active" && status != "archived" {
		return "", fmt.Errorf("%w: status must be active or archived", ErrEngagementInvalid)
	}
	return status, nil
}

// normalizeHackerOneUsername trims and validates a HackerOne username.
// Empty is allowed (field unset); otherwise letters, digits, _, . and - only.
func normalizeHackerOneUsername(u string) (string, error) {
	u = strings.TrimSpace(u)
	if u == "" {
		return "", nil
	}
	if len([]rune(u)) > 64 {
		return "", fmt.Errorf("%w: hackerone_username too long", ErrEngagementInvalid)
	}
	for _, r := range u {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-' {
			continue
		}
		return "", fmt.Errorf("%w: hackerone_username may contain letters, digits, _, . and - only", ErrEngagementInvalid)
	}
	return u, nil
}

func validateEngagementDates(startsOn, endsOn *string) error {
	var starts, ends time.Time
	var hasStarts, hasEnds bool
	if startsOn != nil {
		s := strings.TrimSpace(*startsOn)
		if s == "" {
			return fmt.Errorf("%w: starts_on must be YYYY-MM-DD", ErrEngagementInvalid)
		}
		t, err := time.Parse("2006-01-02", s)
		if err != nil {
			return fmt.Errorf("%w: starts_on must be YYYY-MM-DD", ErrEngagementInvalid)
		}
		*startsOn = s
		starts, hasStarts = t, true
	}
	if endsOn != nil {
		s := strings.TrimSpace(*endsOn)
		if s == "" {
			return fmt.Errorf("%w: ends_on must be YYYY-MM-DD", ErrEngagementInvalid)
		}
		t, err := time.Parse("2006-01-02", s)
		if err != nil {
			return fmt.Errorf("%w: ends_on must be YYYY-MM-DD", ErrEngagementInvalid)
		}
		*endsOn = s
		ends, hasEnds = t, true
	}
	if hasStarts && hasEnds && ends.Before(starts) {
		return fmt.Errorf("%w: ends_on must be on or after starts_on", ErrEngagementInvalid)
	}
	return nil
}

func normalizeEngagementCompanyIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return []int64{}, nil
	}
	seen := make(map[int64]struct{}, min(len(ids), MaxTaskCompanyCount))
	out := make([]int64, 0, min(len(ids), MaxTaskCompanyCount))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: company id must be positive", ErrEngagementInvalid)
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
		if len(out) > MaxTaskCompanyCount {
			return nil, fmt.Errorf("%w: got more than %d unique companies", ErrEngagementInvalid, MaxTaskCompanyCount)
		}
	}
	return out, nil
}

func nullDateArg(v *string) any {
	if v == nil {
		return nil
	}
	return *v
}

func scanNullableDate(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	s := ns.String
	return &s
}

func ensureCompaniesExistTx(tx *sql.Tx, companyIDs []int64) error {
	if len(companyIDs) == 0 {
		return nil
	}
	var count int
	if err := tx.QueryRow(`SELECT count(*) FROM companies WHERE id = ANY($1::bigint[])`, companyIDs).Scan(&count); err != nil {
		return err
	}
	if count != len(companyIDs) {
		return fmt.Errorf("%w: company not found", ErrEngagementInvalid)
	}
	return nil
}

func insertEngagementCompaniesTx(tx *sql.Tx, engagementID int64, companyIDs []int64) error {
	for _, companyID := range companyIDs {
		if _, err := tx.Exec(`
INSERT INTO engagement_companies(engagement_id, company_id)
VALUES ($1, $2)
ON CONFLICT DO NOTHING`, engagementID, companyID); err != nil {
			return err
		}
	}
	return nil
}

func loadEngagementCompanyIDs(q interface {
	Query(query string, args ...any) (*sql.Rows, error)
}, engagementID int64) ([]int64, error) {
	rows, err := q.Query(`
SELECT company_id FROM engagement_companies
WHERE engagement_id = $1
ORDER BY company_id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func scanEngagementRow(sc interface{ Scan(...any) error }) (*Engagement, error) {
	e := &Engagement{CompanyIDs: []int64{}}
	var startsOn, endsOn sql.NullString
	if err := sc.Scan(
		&e.ID, &e.Name, &e.Description, &e.Status, &e.HackerOneUsername,
		&startsOn, &endsOn, &e.CreatedAt, &e.UpdatedAt,
	); err != nil {
		return nil, err
	}
	e.StartsOn = scanNullableDate(startsOn)
	e.EndsOn = scanNullableDate(endsOn)
	return e, nil
}

const engagementCols = `id, name, description, status, hackerone_username, starts_on::text, ends_on::text, created_at::text, updated_at::text`

// CreateEngagement inserts an engagement and optional company links in one tx.
func (s *EngagementStore) CreateEngagement(name, description, status, hackerOneUsername string, startsOn, endsOn *string, companyIDs []int64) (*Engagement, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%w: engagement name cannot be empty", ErrEngagementInvalid)
	}
	status, err := normalizeEngagementStatus(status, true)
	if err != nil {
		return nil, err
	}
	hackerOneUsername, err = normalizeHackerOneUsername(hackerOneUsername)
	if err != nil {
		return nil, err
	}
	if err := validateEngagementDates(startsOn, endsOn); err != nil {
		return nil, err
	}
	companyIDs, err = normalizeEngagementCompanyIDs(companyIDs)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := ensureCompaniesExistTx(tx, companyIDs); err != nil {
		return nil, err
	}
	e := &Engagement{CompanyIDs: []int64{}}
	var startsNS, endsNS sql.NullString
	if err := tx.QueryRow(`
INSERT INTO engagements(name, description, status, hackerone_username, starts_on, ends_on)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING `+engagementCols,
		name, description, status, hackerOneUsername, nullDateArg(startsOn), nullDateArg(endsOn),
	).Scan(&e.ID, &e.Name, &e.Description, &e.Status, &e.HackerOneUsername, &startsNS, &endsNS, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return nil, err
	}
	e.StartsOn = scanNullableDate(startsNS)
	e.EndsOn = scanNullableDate(endsNS)
	if err := insertEngagementCompaniesTx(tx, e.ID, companyIDs); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	e.CompanyIDs = companyIDs
	return e, nil
}

// GetEngagement returns one engagement by id (nil, nil when missing).
func (s *EngagementStore) GetEngagement(id int64) (*Engagement, error) {
	e, err := scanEngagementRow(s.db.QueryRow(`SELECT `+engagementCols+` FROM engagements WHERE id = $1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	companyIDs, err := loadEngagementCompanyIDs(s.db, id)
	if err != nil {
		return nil, err
	}
	e.CompanyIDs = companyIDs
	return e, nil
}

// ListEngagements returns summaries ordered active first, then updated_at DESC.
func (s *EngagementStore) ListEngagements() ([]*EngagementSummary, error) {
	rows, err := s.db.Query(`
SELECT e.id, e.name, e.description, e.status, e.hackerone_username, e.starts_on::text, e.ends_on::text,
       e.created_at::text, e.updated_at::text,
       COALESCE(tc.task_count, 0), COALESCE(cc.company_count, 0)
FROM engagements e
LEFT JOIN (
    SELECT engagement_id, count(*)::int AS task_count
    FROM tasks
    WHERE deleted_at IS NULL AND engagement_id IS NOT NULL
    GROUP BY engagement_id
) tc ON tc.engagement_id = e.id
LEFT JOIN (
    SELECT engagement_id, count(*)::int AS company_count
    FROM engagement_companies
    GROUP BY engagement_id
) cc ON cc.engagement_id = e.id
ORDER BY CASE WHEN e.status = 'active' THEN 0 ELSE 1 END, e.updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EngagementSummary
	for rows.Next() {
		sum := &EngagementSummary{Engagement: Engagement{CompanyIDs: []int64{}}}
		var startsOn, endsOn sql.NullString
		if err := rows.Scan(
			&sum.ID, &sum.Name, &sum.Description, &sum.Status, &sum.HackerOneUsername,
			&startsOn, &endsOn, &sum.CreatedAt, &sum.UpdatedAt,
			&sum.TaskCount, &sum.CompanyCount,
		); err != nil {
			return nil, err
		}
		sum.StartsOn = scanNullableDate(startsOn)
		sum.EndsOn = scanNullableDate(endsOn)
		out = append(out, sum)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, sum := range out {
		companyIDs, err := loadEngagementCompanyIDs(s.db, sum.ID)
		if err != nil {
			return nil, err
		}
		sum.CompanyIDs = companyIDs
	}
	if out == nil {
		out = []*EngagementSummary{}
	}
	return out, nil
}

// UpdateEngagement updates fields; company links are untouched.
func (s *EngagementStore) UpdateEngagement(id int64, name, description, status, hackerOneUsername string, startsOn, endsOn *string) (*Engagement, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%w: engagement name cannot be empty", ErrEngagementInvalid)
	}
	status, err := normalizeEngagementStatus(status, false)
	if err != nil {
		return nil, err
	}
	if err := validateEngagementDates(startsOn, endsOn); err != nil {
		return nil, err
	}
	hackerOneUsername, err = normalizeHackerOneUsername(hackerOneUsername)
	if err != nil {
		return nil, err
	}
	e, err := scanEngagementRow(s.db.QueryRow(`
UPDATE engagements
SET name = $2, description = $3, status = $4, hackerone_username = $5, starts_on = $6, ends_on = $7
WHERE id = $1
RETURNING `+engagementCols, id, name, description, status, hackerOneUsername, nullDateArg(startsOn), nullDateArg(endsOn)))
	if err == sql.ErrNoRows {
		return nil, ErrEngagementNotFound
	}
	if err != nil {
		return nil, err
	}
	companyIDs, err := loadEngagementCompanyIDs(s.db, id)
	if err != nil {
		return nil, err
	}
	e.CompanyIDs = companyIDs
	return e, nil
}

// SetEngagementCompanies replaces company links in one tx.
func (s *EngagementStore) SetEngagementCompanies(id int64, companyIDs []int64) (*Engagement, error) {
	companyIDs, err := normalizeEngagementCompanyIDs(companyIDs)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var exists int64
	if err := tx.QueryRow(`SELECT id FROM engagements WHERE id = $1`, id).Scan(&exists); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrEngagementNotFound
		}
		return nil, err
	}
	if err := ensureCompaniesExistTx(tx, companyIDs); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM engagement_companies WHERE engagement_id = $1`, id); err != nil {
		return nil, err
	}
	if err := insertEngagementCompaniesTx(tx, id, companyIDs); err != nil {
		return nil, err
	}
	e, err := scanEngagementRow(tx.QueryRow(`SELECT `+engagementCols+` FROM engagements WHERE id = $1`, id))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	e.CompanyIDs = companyIDs
	return e, nil
}

// DeleteEngagement deletes the engagement row (company links cascade; tasks detach via FK).
func (s *EngagementStore) DeleteEngagement(id int64) error {
	res, err := s.db.Exec(`DELETE FROM engagements WHERE id = $1`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrEngagementNotFound
	}
	return nil
}

// AssignTasks sets tasks.engagement_id for the given ids. engagementID 0 unassigns.
// Returns the number of alive tasks actually updated.
func (s *EngagementStore) AssignTasks(engagementID int64, taskIDs []int64) (assigned int, err error) {
	if len(taskIDs) == 0 {
		return 0, nil
	}
	for _, id := range taskIDs {
		if id <= 0 {
			return 0, fmt.Errorf("%w: task id must be positive", ErrEngagementInvalid)
		}
	}
	if engagementID < 0 {
		return 0, fmt.Errorf("%w: engagement id must be non-negative", ErrEngagementInvalid)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var engArg any
	if engagementID == 0 {
		engArg = nil
	} else {
		var exists int64
		if err := tx.QueryRow(`SELECT id FROM engagements WHERE id = $1`, engagementID).Scan(&exists); err != nil {
			if err == sql.ErrNoRows {
				return 0, ErrEngagementNotFound
			}
			return 0, err
		}
		engArg = engagementID
	}
	res, err := tx.Exec(`
UPDATE tasks SET engagement_id = $2
WHERE id = ANY($1::bigint[]) AND deleted_at IS NULL`, taskIDs, engArg)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, fmt.Errorf("%w: task not found", ErrEngagementInvalid)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(n), nil
}

// EngagementIDForTask returns the task's engagement_id (nil when unassigned/missing).
func (s *EngagementStore) EngagementIDForTask(taskID int64) (*int64, error) {
	var id sql.NullInt64
	err := s.db.QueryRow(`
SELECT engagement_id FROM tasks WHERE id = $1 AND deleted_at IS NULL`, taskID).Scan(&id)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !id.Valid {
		return nil, nil
	}
	v := id.Int64
	return &v, nil
}

// EngagementForTask returns the engagement the task belongs to (nil, nil when unassigned/missing).
func (s *EngagementStore) EngagementForTask(taskID int64) (*Engagement, error) {
	id, err := s.EngagementIDForTask(taskID)
	if err != nil || id == nil {
		return nil, err
	}
	return s.GetEngagement(*id)
}

// Engagement returns this exploration's task engagement (nil, nil when unassigned).
func (s *ExplorationStore) Engagement() (*Engagement, error) {
	return s.db.Engagements().EngagementForTask(s.expID)
}
