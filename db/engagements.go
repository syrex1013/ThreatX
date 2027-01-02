package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Engagement is a row in the engagements table with linked company ids.
type Engagement struct {
	ID                int64    `json:"id"`
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Status            string   `json:"status"`             // "active" | "archived"
	HackerOneUsername string   `json:"hackerone_username"` // HackerOne profile username for program test-account naming; "" = unset
	BugBounty         bool     `json:"bug_bounty"`
	ProgramURL        string   `json:"program_url"`
	ProgramPlatform   string   `json:"program_platform"` // "" | "bugcrowd" | "hackerone"; derived from ProgramURL host
	BugcrowdUsername  string   `json:"bugcrowd_username"`
	ProgramGuidelines string   `json:"program_guidelines"`
	ProgramHosts      []string `json:"program_hosts"`
	ProgramFetchedAt  *string  `json:"program_fetched_at,omitempty"`
	ProgramFetchError string   `json:"program_fetch_error"`
	StartsOn          *string  `json:"starts_on,omitempty"` // YYYY-MM-DD
	EndsOn            *string  `json:"ends_on,omitempty"`
	CompanyIDs        []int64  `json:"company_ids"`
	CreatedAt         string   `json:"created_at"`
	UpdatedAt         string   `json:"updated_at"`
}

// EngagementInput is the shared create/update input. ProgramURL is raw;
// the store normalizes it and derives ProgramPlatform.
type EngagementInput struct {
	Name, Description, Status           string
	HackerOneUsername, BugcrowdUsername string
	BugBounty                           bool
	ProgramURL                          string
	StartsOn, EndsOn                    *string
	CompanyIDs                          []int64 // create only; ignored on update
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
	ErrEngagementHasTasks = errors.New("engagement still has tasks; move them to another engagement first")
)

// DefaultEngagementName is the engagement automatically assigned to tasks
// created without an explicit engagement.
const DefaultEngagementName = "Default"

// ensureDefaultEngagementTx returns the Default engagement id, creating it if
// needed. The advisory lock serialises concurrent lazy creation.
func ensureDefaultEngagementTx(tx *sql.Tx) (int64, error) {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(7337741020)`); err != nil {
		return 0, err
	}
	var id int64
	err := tx.QueryRow(`SELECT id FROM engagements WHERE name=$1 ORDER BY id LIMIT 1`, DefaultEngagementName).Scan(&id)
	if err == sql.ErrNoRows {
		err = tx.QueryRow(`INSERT INTO engagements(name, description, status) VALUES($1,$2,'active') RETURNING id`,
			DefaultEngagementName, "Default engagement for tasks created without an explicit engagement").Scan(&id)
	}
	return id, err
}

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

// normalizePlatformUsername trims and validates a platform username.
// Empty is allowed (field unset); otherwise letters, digits, _, . and - only.
func normalizePlatformUsername(u, field string) (string, error) {
	u = strings.TrimSpace(u)
	if u == "" {
		return "", nil
	}
	if len([]rune(u)) > 64 {
		return "", fmt.Errorf("%w: %s too long", ErrEngagementInvalid, field)
	}
	for _, r := range u {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-' {
			continue
		}
		return "", fmt.Errorf("%w: %s may contain letters, digits, _, . and - only", ErrEngagementInvalid, field)
	}
	return u, nil
}

// NormalizeProgramURL validates a bug-bounty program URL and derives its
// platform from the host. Empty input yields empty outputs, no error.
func NormalizeProgramURL(raw string) (normalizedURL, platform string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", nil
	}
	u, perr := url.Parse(raw)
	if perr != nil || u.Scheme != "https" || u.User != nil || u.Host == "" {
		return "", "", fmt.Errorf("%w: program_url must be a bugcrowd.com or hackerone.com URL", ErrEngagementInvalid)
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "bugcrowd.com" || strings.HasSuffix(host, ".bugcrowd.com"):
		platform = "bugcrowd"
	case host == "hackerone.com" || strings.HasSuffix(host, ".hackerone.com"):
		platform = "hackerone"
	default:
		return "", "", fmt.Errorf("%w: program_url must be a bugcrowd.com or hackerone.com URL", ErrEngagementInvalid)
	}
	return raw, platform, nil
}

func (in *EngagementInput) normalize(allowEmptyStatus bool) (string, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return "", fmt.Errorf("%w: engagement name cannot be empty", ErrEngagementInvalid)
	}
	status, err := normalizeEngagementStatus(in.Status, allowEmptyStatus)
	if err != nil {
		return "", err
	}
	in.Status = status
	in.HackerOneUsername, err = normalizePlatformUsername(in.HackerOneUsername, "hackerone_username")
	if err != nil {
		return "", err
	}
	in.BugcrowdUsername, err = normalizePlatformUsername(in.BugcrowdUsername, "bugcrowd_username")
	if err != nil {
		return "", err
	}
	if err := validateEngagementDates(in.StartsOn, in.EndsOn); err != nil {
		return "", err
	}
	normalizedURL, platform, err := NormalizeProgramURL(in.ProgramURL)
	if err != nil {
		return "", err
	}
	if in.BugBounty && normalizedURL == "" {
		return "", fmt.Errorf("%w: program_url is required when bug bounty is enabled", ErrEngagementInvalid)
	}
	in.ProgramURL = normalizedURL
	return platform, nil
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
	e := &Engagement{CompanyIDs: []int64{}, ProgramHosts: []string{}}
	var startsOn, endsOn, fetchedAt sql.NullString
	var hostsJSON string
	if err := sc.Scan(
		&e.ID, &e.Name, &e.Description, &e.Status, &e.HackerOneUsername,
		&startsOn, &endsOn, &e.CreatedAt, &e.UpdatedAt,
		&e.BugBounty, &e.ProgramURL, &e.ProgramPlatform, &e.BugcrowdUsername,
		&e.ProgramGuidelines, &hostsJSON, &fetchedAt, &e.ProgramFetchError,
	); err != nil {
		return nil, err
	}
	e.StartsOn = scanNullableDate(startsOn)
	e.EndsOn = scanNullableDate(endsOn)
	e.ProgramFetchedAt = scanNullableDate(fetchedAt)
	if hostsJSON != "" {
		var hosts []string
		if err := json.Unmarshal([]byte(hostsJSON), &hosts); err == nil && hosts != nil {
			e.ProgramHosts = hosts
		}
	}
	return e, nil
}

const engagementCols = `id, name, description, status, hackerone_username, starts_on::text, ends_on::text, created_at::text, updated_at::text, bug_bounty, program_url, program_platform, bugcrowd_username, program_guidelines, program_hosts, program_fetched_at::text, program_fetch_error`

// CreateEngagement inserts an engagement and optional company links in one tx.
func (s *EngagementStore) CreateEngagement(in EngagementInput) (*Engagement, error) {
	platform, err := in.normalize(true)
	if err != nil {
		return nil, err
	}
	companyIDs, err := normalizeEngagementCompanyIDs(in.CompanyIDs)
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
	e, err := scanEngagementRow(tx.QueryRow(`
INSERT INTO engagements(name, description, status, hackerone_username, bug_bounty, program_url, program_platform, bugcrowd_username, starts_on, ends_on)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING `+engagementCols,
		in.Name, in.Description, in.Status, in.HackerOneUsername, in.BugBounty, in.ProgramURL, platform, in.BugcrowdUsername, nullDateArg(in.StartsOn), nullDateArg(in.EndsOn),
	))
	if err != nil {
		return nil, err
	}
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
       e.created_at::text, e.updated_at::text, e.bug_bounty, e.program_url, e.program_platform, e.bugcrowd_username, e.program_guidelines, e.program_hosts, e.program_fetched_at::text, e.program_fetch_error,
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
		sum := &EngagementSummary{Engagement: Engagement{CompanyIDs: []int64{}, ProgramHosts: []string{}}}
		var startsOn, endsOn, fetchedAt sql.NullString
		var hostsJSON string
		if err := rows.Scan(
			&sum.ID, &sum.Name, &sum.Description, &sum.Status, &sum.HackerOneUsername,
			&startsOn, &endsOn, &sum.CreatedAt, &sum.UpdatedAt,
			&sum.BugBounty, &sum.ProgramURL, &sum.ProgramPlatform, &sum.BugcrowdUsername,
			&sum.ProgramGuidelines, &hostsJSON, &fetchedAt, &sum.ProgramFetchError,
			&sum.TaskCount, &sum.CompanyCount,
		); err != nil {
			return nil, err
		}
		sum.StartsOn = scanNullableDate(startsOn)
		sum.EndsOn = scanNullableDate(endsOn)
		sum.ProgramFetchedAt = scanNullableDate(fetchedAt)
		if hostsJSON != "" {
			var hosts []string
			if err := json.Unmarshal([]byte(hostsJSON), &hosts); err == nil && hosts != nil {
				sum.ProgramHosts = hosts
			}
		}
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
func (s *EngagementStore) UpdateEngagement(id int64, in EngagementInput) (*Engagement, error) {
	platform, err := in.normalize(false)
	if err != nil {
		return nil, err
	}
	e, err := scanEngagementRow(s.db.QueryRow(`
UPDATE engagements
SET name = $2, description = $3, status = $4, hackerone_username = $5, starts_on = $6, ends_on = $7, bug_bounty = $8, program_url = $9, program_platform = $10, bugcrowd_username = $11
WHERE id = $1
RETURNING `+engagementCols, id, in.Name, in.Description, in.Status, in.HackerOneUsername, nullDateArg(in.StartsOn), nullDateArg(in.EndsOn), in.BugBounty, in.ProgramURL, platform, in.BugcrowdUsername))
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

// SetEngagementProgramFetch records a program fetch attempt. Keeper mode
// (guidelines == "" && hosts == nil) preserves stored guidelines/hosts.
func (s *EngagementStore) SetEngagementProgramFetch(id int64, guidelines string, hosts []string, fetchedAt string, fetchErr string) error {
	var tag sql.Result
	var err error
	if guidelines == "" && hosts == nil {
		tag, err = s.db.Exec(`UPDATE engagements SET program_fetched_at = $2, program_fetch_error = $3 WHERE id = $1`, id, fetchedAt, fetchErr)
	} else {
		if hosts == nil {
			hosts = []string{}
		}
		raw, merr := json.Marshal(hosts)
		if merr != nil {
			return merr
		}
		tag, err = s.db.Exec(`UPDATE engagements SET program_guidelines = $2, program_hosts = $3, program_fetched_at = $4, program_fetch_error = $5 WHERE id = $1`, id, guidelines, string(raw), fetchedAt, fetchErr)
	}
	if err != nil {
		return err
	}
	n, err := tag.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrEngagementNotFound
	}
	return nil
}

// EngagementTaskIDs lists task ids belonging to an engagement.
func (s *EngagementStore) EngagementTaskIDs(id int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT id FROM tasks WHERE engagement_id = $1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var taskID int64
		if err := rows.Scan(&taskID); err != nil {
			return nil, err
		}
		out = append(out, taskID)
	}
	return out, rows.Err()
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
	var taskCount int64
	if err := s.db.QueryRow(`SELECT count(*) FROM tasks WHERE engagement_id = $1`, id).Scan(&taskCount); err != nil {
		return err
	}
	if taskCount > 0 {
		return ErrEngagementHasTasks
	}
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

// AssignTasks sets tasks.engagement_id for the given ids. engagementID 0 moves
// the tasks to the Default engagement (tasks always belong to an engagement).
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
	var engArg int64
	if engagementID == 0 {
		defID, derr := ensureDefaultEngagementTx(tx)
		if derr != nil {
			return 0, derr
		}
		engArg = defID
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
