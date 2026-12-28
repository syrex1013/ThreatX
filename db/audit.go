package db

import (
	"database/sql"
	"fmt"
)

// AuditJob is one persisted SAST job row.
type AuditJob struct {
	ID         int64  `json:"id"`
	TaskID     int64  `json:"task_id"`
	RepoURL    string `json:"repo_url"`
	CommitSHA  string `json:"commit_sha"`
	Status     string `json:"status"`
	ReportPath string `json:"report_path"`
	CreatedAt  string `json:"created_at"`
}

// AuditFinding is one normalized SAST finding row.
type AuditFinding struct {
	ID         int64    `json:"id"`
	JobID      int64    `json:"job_id"`
	TaskID     int64    `json:"task_id"`
	File       string   `json:"file"`
	Line       int      `json:"line"`
	Rule       string   `json:"rule"`
	Severity   string   `json:"severity"`
	Message    string   `json:"message"`
	Dataflow   []string `json:"dataflow"`
	Confidence string   `json:"confidence"`
}

// CreateAuditJob inserts a pending audit job.
func (s *AssetStore) CreateAuditJob(taskID int64, repoURL string) (*AuditJob, error) {
	var j AuditJob
	err := s.db.QueryRow(`INSERT INTO audit_jobs(task_id, repo_url, status) VALUES ($1,$2,'pending')
		RETURNING id, task_id, repo_url, commit_sha, status, report_path, COALESCE(created_at::text,'')`,
		taskID, repoURL).Scan(&j.ID, &j.TaskID, &j.RepoURL, &j.CommitSHA, &j.Status, &j.ReportPath, &j.CreatedAt)
	return &j, err
}

// FinishAuditJob records the final state.
func (s *AssetStore) FinishAuditJob(jobID int64, status, commitSHA, reportPath string) error {
	_, err := s.db.Exec(`UPDATE audit_jobs SET status=$2, commit_sha=$3, report_path=$4 WHERE id=$1`,
		jobID, status, commitSHA, reportPath)
	return err
}

// InsertAuditFinding stores one normalized finding.
func (s *AssetStore) InsertAuditFinding(f AuditFinding) (int64, error) {
	var id int64
	err := s.db.QueryRow(`INSERT INTO audit_findings(job_id, task_id, file, line, rule, severity, message, dataflow, confidence)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		f.JobID, f.TaskID, f.File, f.Line, f.Rule, f.Severity, f.Message, jsonbStrings(f.Dataflow), f.Confidence).Scan(&id)
	return id, err
}

// ListAuditFindings returns one job's findings deterministically ordered.
func (s *AssetStore) ListAuditFindings(jobID int64) ([]AuditFinding, error) {
	rows, err := s.db.Query(`SELECT id, job_id, task_id, file, line, rule, severity, message, dataflow::text, confidence
		FROM audit_findings WHERE job_id=$1 ORDER BY file, line, rule`, jobID)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []AuditFinding
	for rows.Next() {
		var f AuditFinding
		var raw string
		if err := rows.Scan(&f.ID, &f.JobID, &f.TaskID, &f.File, &f.Line, &f.Rule, &f.Severity, &f.Message, &raw, &f.Confidence); err != nil {
			return nil, err
		}
		f.Dataflow = parseJSONStrings(raw)
		out = append(out, f)
	}
	return out, rows.Err()
}

func jsonbStrings(v []string) string {
	if len(v) == 0 {
		return "[]"
	}
	b := "["
	for i, s := range v {
		if i > 0 {
			b += ","
		}
		b += fmt.Sprintf("%q", s)
	}
	return b + "]"
}

func parseJSONStrings(raw string) []string {
	var out []string
	if raw == "" || raw == "[]" {
		return out
	}
	// small JSON string array parser
	for i := 0; i < len(raw); i++ {
		if raw[i] == '"' {
			j := i + 1
			for j < len(raw) && raw[j] != '"' {
				j++
			}
			if j < len(raw) {
				out = append(out, raw[i+1:j])
			}
			i = j
		}
	}
	return out
}
