package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Report is a persistent pentest report deliverable scoped to one task or engagement.
type Report struct {
	ID              int64   `json:"id"`
	Title           string  `json:"title"`
	ScopeKind       string  `json:"scope_kind"` // task | engagement
	TaskID          *int64  `json:"task_id,omitempty"`
	EngagementID    *int64  `json:"engagement_id,omitempty"`
	Status          string  `json:"status"` // draft | final
	TargetName      string  `json:"target_name"`
	ClientName      string  `json:"client_name"`
	TesterName      string  `json:"tester_name"`
	TesterEmail     string  `json:"tester_email"`
	ScopeURLs       string  `json:"scope_urls"`
	AuthNote        string  `json:"auth_note"`
	Methodology     string  `json:"methodology"`
	ReportDate      *string `json:"report_date,omitempty"` // YYYY-MM-DD; nil = today at render
	PlanningText    string  `json:"planning_text"`
	ExecutionText   string  `json:"execution_text"`
	ReportingText   string  `json:"reporting_text"`
	AdditionalNotes string  `json:"additional_notes"`
	FindingIDs      []int64 `json:"finding_ids"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
}

// ReportSummary extends Report with a finding count (list view).
type ReportSummary struct {
	Report
	FindingCount int `json:"finding_count"`
}

// ReportStore operates on reports.
type ReportStore struct{ db *DB }

var (
	ErrReportNotFound = errors.New("report not found")
	ErrReportInvalid  = errors.New("invalid report")
)

// Reports returns the report store.
func (d *DB) Reports() *ReportStore { return &ReportStore{db: d} }

// ReportUpdate carries pointer fields for every editable column; nil = leave unchanged,
// pointer to "" = clear.
type ReportUpdate struct {
	Title           *string
	Status          *string
	TargetName      *string
	ClientName      *string
	TesterName      *string
	TesterEmail     *string
	ScopeURLs       *string
	AuthNote        *string
	Methodology     *string
	ReportDate      *string
	PlanningText    *string
	ExecutionText   *string
	ReportingText   *string
	AdditionalNotes *string
	FindingIDs      *[]int64
}

const reportCols = `id, title, scope_kind, task_id, engagement_id, status, target_name, client_name, tester_name, tester_email, scope_urls, auth_note, methodology, report_date::text, planning_text, execution_text, reporting_text, additional_notes, finding_ids::text, created_at::text, updated_at::text`

// parseBigintArrayText parses a PostgreSQL bigint[] text literal ("{1,2}").
// The driver returns BIGINT[] as text, so reportCols selects finding_ids::text.
func parseBigintArrayText(s string) []int64 {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(s), "}"), "{"))
	if s == "" {
		return []int64{}
	}
	parts := strings.Split(s, ",")
	out := make([]int64, 0, len(parts))
	for _, part := range parts {
		var v int64
		if _, err := fmt.Sscan(strings.TrimSpace(part), &v); err == nil {
			out = append(out, v)
		}
	}
	return out
}

func bigintArrayLiteral(ids []int64) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprint(id)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func scanReportRow(sc interface{ Scan(...any) error }) (*Report, error) {
	r := &Report{FindingIDs: []int64{}}
	var reportDate sql.NullString
	var findingIDsText string
	if err := sc.Scan(
		&r.ID, &r.Title, &r.ScopeKind, &r.TaskID, &r.EngagementID, &r.Status,
		&r.TargetName, &r.ClientName, &r.TesterName, &r.TesterEmail, &r.ScopeURLs,
		&r.AuthNote, &r.Methodology, &reportDate, &r.PlanningText, &r.ExecutionText,
		&r.ReportingText, &r.AdditionalNotes, &findingIDsText, &r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return nil, err
	}
	r.ReportDate = scanNullableDate(reportDate)
	r.FindingIDs = parseBigintArrayText(findingIDsText)
	if r.FindingIDs == nil {
		r.FindingIDs = []int64{}
	}
	return r, nil
}

func normalizeReportDate(v *string) (*string, error) {
	if v == nil {
		return nil, nil
	}
	s := strings.TrimSpace(*v)
	if s == "" {
		return nil, nil
	}
	if _, err := time.Parse("2006-01-02", s); err != nil {
		return nil, fmt.Errorf("%w: report_date must be YYYY-MM-DD", ErrReportInvalid)
	}
	return &s, nil
}

func dedupeFindingIDs(ids []int64) ([]int64, error) {
	out := []int64{}
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: finding id must be positive", ErrReportInvalid)
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func (s *ReportStore) ensureFindingsExist(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM findings WHERE id = ANY($1::bigint[])`, ids).Scan(&count); err != nil {
		return err
	}
	if count != len(ids) {
		return fmt.Errorf("%w: finding not found", ErrReportInvalid)
	}
	return nil
}

// CreateReport inserts a report after validating scope pairing and finding ids.
func (s *ReportStore) CreateReport(in Report) (*Report, error) {
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" {
		return nil, fmt.Errorf("%w: title required", ErrReportInvalid)
	}
	if in.ScopeKind != "task" && in.ScopeKind != "engagement" {
		return nil, fmt.Errorf("%w: scope_kind must be task or engagement", ErrReportInvalid)
	}
	if in.ScopeKind == "task" {
		if in.TaskID == nil || in.EngagementID != nil {
			return nil, fmt.Errorf("%w: task scope requires task_id only", ErrReportInvalid)
		}
		var exists bool
		if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, *in.TaskID).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("%w: task not found", ErrReportInvalid)
		}
	} else {
		if in.EngagementID == nil || in.TaskID != nil {
			return nil, fmt.Errorf("%w: engagement scope requires engagement_id only", ErrReportInvalid)
		}
		var exists bool
		if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM engagements WHERE id=$1)`, *in.EngagementID).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("%w: engagement not found", ErrReportInvalid)
		}
	}
	if in.Status == "" {
		in.Status = "draft"
	}
	if in.Status != "draft" && in.Status != "final" {
		return nil, fmt.Errorf("%w: status must be draft or final", ErrReportInvalid)
	}
	reportDate, err := normalizeReportDate(in.ReportDate)
	if err != nil {
		return nil, err
	}
	findingIDs, err := dedupeFindingIDs(in.FindingIDs)
	if err != nil {
		return nil, err
	}
	if err := s.ensureFindingsExist(findingIDs); err != nil {
		return nil, err
	}
	r, err := scanReportRow(s.db.QueryRow(`
INSERT INTO reports(title, scope_kind, task_id, engagement_id, status, target_name, client_name, tester_name, tester_email, scope_urls, auth_note, methodology, report_date, planning_text, execution_text, reporting_text, additional_notes, finding_ids)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18::bigint[])
RETURNING `+reportCols,
		in.Title, in.ScopeKind, in.TaskID, in.EngagementID, in.Status, in.TargetName, in.ClientName,
		in.TesterName, in.TesterEmail, in.ScopeURLs, in.AuthNote, in.Methodology, nullDateArg(reportDate),
		in.PlanningText, in.ExecutionText, in.ReportingText, in.AdditionalNotes, bigintArrayLiteral(findingIDs)))
	if err != nil {
		return nil, err
	}
	return r, nil
}

// GetReport returns one report, or (nil, nil) when missing.
func (s *ReportStore) GetReport(id int64) (*Report, error) {
	r, err := scanReportRow(s.db.QueryRow(`SELECT `+reportCols+` FROM reports WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// ListReports returns summaries ordered by updated_at DESC, id DESC.
func (s *ReportStore) ListReports() ([]*ReportSummary, error) {
	rows, err := s.db.Query(`SELECT ` + reportCols + `, COALESCE(array_length(finding_ids,1),0) FROM reports ORDER BY updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ReportSummary{}
	for rows.Next() {
		sum := &ReportSummary{Report: Report{FindingIDs: []int64{}}}
		var reportDate sql.NullString
		var findingIDsText string
		if err := rows.Scan(
			&sum.ID, &sum.Title, &sum.ScopeKind, &sum.TaskID, &sum.EngagementID, &sum.Status,
			&sum.TargetName, &sum.ClientName, &sum.TesterName, &sum.TesterEmail, &sum.ScopeURLs,
			&sum.AuthNote, &sum.Methodology, &reportDate, &sum.PlanningText, &sum.ExecutionText,
			&sum.ReportingText, &sum.AdditionalNotes, &findingIDsText, &sum.CreatedAt, &sum.UpdatedAt,
			&sum.FindingCount,
		); err != nil {
			return nil, err
		}
		sum.ReportDate = scanNullableDate(reportDate)
		sum.FindingIDs = parseBigintArrayText(findingIDsText)
		if sum.FindingIDs == nil {
			sum.FindingIDs = []int64{}
		}
		out = append(out, sum)
	}
	return out, rows.Err()
}

// UpdateReport applies pointer-field updates; nil fields are left unchanged.
func (s *ReportStore) UpdateReport(id int64, in ReportUpdate) (*Report, error) {
	if in.Status != nil && *in.Status != "draft" && *in.Status != "final" {
		return nil, fmt.Errorf("%w: status must be draft or final", ErrReportInvalid)
	}
	if in.ReportDate != nil {
		nd, err := normalizeReportDate(in.ReportDate)
		if err != nil {
			return nil, err
		}
		in.ReportDate = nd
	}
	var findingIDsArg any
	if in.FindingIDs != nil {
		ids, err := dedupeFindingIDs(*in.FindingIDs)
		if err != nil {
			return nil, err
		}
		findingIDsArg = bigintArrayLiteral(ids)
		if err := s.ensureFindingsExist(ids); err != nil {
			return nil, err
		}
	}
	r, err := scanReportRow(s.db.QueryRow(`
UPDATE reports SET
  title = COALESCE($2, title),
  status = COALESCE($3, status),
  target_name = COALESCE($4, target_name),
  client_name = COALESCE($5, client_name),
  tester_name = COALESCE($6, tester_name),
  tester_email = COALESCE($7, tester_email),
  scope_urls = COALESCE($8, scope_urls),
  auth_note = COALESCE($9, auth_note),
  methodology = COALESCE($10, methodology),
  report_date = COALESCE($11::date, report_date),
  planning_text = COALESCE($12, planning_text),
  execution_text = COALESCE($13, execution_text),
  reporting_text = COALESCE($14, reporting_text),
  additional_notes = COALESCE($15, additional_notes),
  finding_ids = COALESCE($16::bigint[], finding_ids)
WHERE id = $1
RETURNING `+reportCols,
		id, in.Title, in.Status, in.TargetName, in.ClientName, in.TesterName, in.TesterEmail,
		in.ScopeURLs, in.AuthNote, in.Methodology, nullDateArg(in.ReportDate), in.PlanningText,
		in.ExecutionText, in.ReportingText, in.AdditionalNotes, findingIDsArg))
	if err == sql.ErrNoRows {
		return nil, ErrReportNotFound
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// DeleteReport hard-deletes one report.
func (s *ReportStore) DeleteReport(id int64) error {
	res, err := s.db.Exec(`DELETE FROM reports WHERE id=$1`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrReportNotFound
	}
	return nil
}

// EngagementScopeURLs returns newline-joined task descriptions for an engagement.
func (s *ReportStore) EngagementScopeURLs(engagementID int64) (string, error) {
	var out sql.NullString
	if err := s.db.QueryRow(`SELECT string_agg(description, E'\n') FROM (SELECT description FROM tasks WHERE engagement_id=$1 AND deleted_at IS NULL ORDER BY created_at) t`, engagementID).Scan(&out); err != nil {
		return "", err
	}
	if !out.Valid {
		return "", nil
	}
	return out.String, nil
}

// VerifiedFindingsForEngagement returns verified findings on tasks of an engagement, severity ordered.
func (s *ReportStore) VerifiedFindingsForEngagement(engagementID int64) ([]*DBFinding, error) {
	rows, err := s.db.Query(`SELECT `+findingSelectCols+`, COALESCE(f.report, '')
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.verification_status='verified' AND f.task_id IN (SELECT id FROM tasks WHERE engagement_id=$1 AND deleted_at IS NULL)
		ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC, f.id DESC`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DBFinding
	for rows.Next() {
		f := &DBFinding{}
		var aidsJSON string
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.ReportState, &f.CreatedAt,
			&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.PoELevel, &f.VerificationStatus, &f.VerificationNote, &f.Counterevidence, &f.ConfidenceRationale, &f.CvssScore, &f.Asvs, &f.ExploitationConditions, &f.ExploitationResults, &f.Refs, &f.Remediation, &f.TrafficCount, &f.Report); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
		out = append(out, f)
	}
	if out == nil {
		out = []*DBFinding{}
	}
	return out, rows.Err()
}
