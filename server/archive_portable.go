package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

const portableTaskFormat = "threatx-task/1"

type portableFinding struct {
	VulnClass string `json:"vuln_class"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	Report    string `json:"report,omitempty"`
	Status    string `json:"status,omitempty"`
	POE       int    `json:"poe_level,omitempty"`
}

type portableTask struct {
	Format      string            `json:"format"`
	ExportedAt  string            `json:"exported_at"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Goal        string            `json:"goal"`
	Findings    []portableFinding `json:"findings"`
}

// exportTask returns a portable JSON archive of a task and its findings, usable
// for backup/migration across instances without the internal cold-archive pipeline.
func (s *Server) exportTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, 400, "invalid task id")
		return
	}
	tid, _ := strconv.ParseInt(id, 10, 64)
	task, err := pg.GetTask(tid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if task == nil {
		writeErr(w, 404, "task not found")
		return
	}
	rows, err := pg.Query(`SELECT vulnclass, name, severity, summary, evidence, COALESCE(report,''), COALESCE(status,''), COALESCE(poe_level,0)
		FROM findings WHERE task_id=$1 ORDER BY id`, tid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	var findings []portableFinding
	for rows.Next() {
		var f portableFinding
		if err := rows.Scan(&f.VulnClass, &f.Name, &f.Severity, &f.Summary, &f.Evidence, &f.Report, &f.Status, &f.POE); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		findings = append(findings, f)
	}
	if findings == nil {
		findings = []portableFinding{}
	}
	out := portableTask{
		Format: portableTaskFormat, ExportedAt: time.Now().UTC().Format(time.RFC3339),
		Name: task.Name, Description: task.Description, Goal: task.Goal, Findings: findings,
	}
	if out.Name == "" {
		out.Name = "imported-task"
	}
	w.Header().Set("Content-Disposition", `attachment; filename="task-`+id+`-export.json"`)
	writeJSON(w, 200, out)
}

// importTask creates a new task and findings from a portable export archive.
func (s *Server) importTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var in portableTask
	if err := decode(w, r, &in); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if strings.TrimSpace(in.Format) != portableTaskFormat {
		writeErr(w, 400, "unsupported archive format; expected "+portableTaskFormat)
		return
	}
	if strings.TrimSpace(in.Description) == "" && strings.TrimSpace(in.Goal) == "" {
		writeErr(w, 400, "description or goal is required")
		return
	}
	if len(in.Findings) > 5000 {
		writeErr(w, 400, "too many findings in archive")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "imported-task"
	}
	task, err := pg.CreateTaskWithOptions(in.Description, in.Goal, db.TaskCreateOptions{Name: name})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	imported := 0
	for _, f := range in.Findings {
		if strings.TrimSpace(f.Name) == "" && strings.TrimSpace(f.Summary) == "" {
			continue
		}
		fid, err := pg.AddFinding(task.ID, 0, f.VulnClass, f.Name, f.Severity, f.Summary, f.Evidence, "import", nil)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if f.Report != "" {
			_, _ = pg.Exec(`UPDATE findings SET report=$2 WHERE id=$1`, fid, f.Report)
		}
		if f.POE > 0 {
			_, _ = pg.Exec(`UPDATE findings SET poe_level=$2 WHERE id=$1`, fid, f.POE)
		}
		imported++
	}
	s.auditRequest(r, "task.import", strconv.FormatInt(task.ID, 10), map[string]any{"findings": imported})
	writeJSON(w, 201, map[string]any{"task_id": task.ID, "exploration_id": task.ExplorationID, "findings_imported": imported})
}
