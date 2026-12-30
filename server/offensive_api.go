package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/syrex1013/ThreatX/audit"
	"github.com/syrex1013/ThreatX/c2"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/ingest"
	"github.com/syrex1013/ThreatX/protocols"
	"github.com/syrex1013/ThreatX/vulndb"
)

func pathInt64(r *http.Request, name string) int64 {
	n, _ := strconv.ParseInt(r.PathValue(name), 10, 64)
	return n
}

func (s *Server) offensiveTaskID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id := pathInt64(r, "id")
	if id <= 0 {
		writeErr(w, 400, "invalid task id")
		return 0, false
	}
	return id, true
}

func (s *Server) taskOOB(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	rows, err := s.m.assets.ListOOBCallbacks(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"callbacks": rows})
}

func (s *Server) taskDeadHosts(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := s.m.pg.ListDeadHosts(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"dead_hosts": rows})
}

func (s *Server) taskRouteCatalog(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := s.m.pg.ListRouteCatalog(id, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"routes": rows})
}

func (s *Server) taskAuthMatrix(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := s.m.pg.ListAuthChecks(id, 50)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"checks": rows})
}

func (s *Server) taskAttackState(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	states, err := s.m.assets.ListAttackStates(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"states": states})
}

func (s *Server) taskCoverageDomains(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	rows, err := s.m.assets.ListCoverageDomains(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"domains": rows})
}

func (s *Server) taskFailedAngles(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	limit := 50
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 200 {
		limit = v
	}
	rows, err := s.m.assets.ListFailedAngles(id, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"failed_angles": rows})
}

func (s *Server) taskGetMode(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	rec, err := s.m.assets.GetTaskExecutionMode(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rec == nil {
		writeJSON(w, 200, map[string]any{"mode": db.TaskModeStandard, "options": db.TaskModeOptions{}})
		return
	}
	writeJSON(w, 200, rec)
}

func (s *Server) taskSetMode(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	var req struct {
		Mode    string             `json:"mode"`
		Options db.TaskModeOptions `json:"options"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case db.TaskModeStandard, db.TaskModeFastCTF, db.TaskModeLean:
	default:
		writeErr(w, 400, "mode must be standard, fast_ctf or lean")
		return
	}
	opts := req.Options
	if mode == db.TaskModeFastCTF {
		opts.FastCTF = true
	}
	if mode == db.TaskModeLean {
		opts.Lean = true
	}
	rec, err := s.m.assets.SaveTaskExecutionMode(id, mode, opts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rec)
}

func (s *Server) taskBrowserCaptureStart(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	addr, err := s.m.StartBrowserCapture(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": id, "proxy_addr": addr, "mode": "browser_capture"})
}

func (s *Server) taskBrowserCaptureStop(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	if err := s.m.StopBrowserCapture(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"stopped": true})
}

func (s *Server) findingRecordings(w http.ResponseWriter, r *http.Request) {
	id := pathInt64(r, "id")
	if id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	rows, err := s.m.assets.ListRetestRecordings(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"recordings": rows})
}

func (s *Server) auditScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID  int64  `json:"task_id"`
		Path    string `json:"path"`
		RepoURL string `json:"repo_url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	root := strings.TrimSpace(req.Path)
	commit := ""
	if strings.TrimSpace(req.RepoURL) != "" {
		dest := filepath.Join(os.TempDir(), "threatx-audit-api-"+strconv.FormatInt(timeNowUnixNano(), 10))
		sha, err := audit.PullRepo(r.Context(), req.RepoURL, dest)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		defer os.RemoveAll(dest)
		root, commit = dest, sha
	}
	if root == "" {
		writeErr(w, 400, "path or repo_url is required")
		return
	}
	findings, err := audit.ScanLocal(r.Context(), root)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	jobID := int64(0)
	if s.m.assets != nil {
		if job, err := s.m.assets.CreateAuditJob(req.TaskID, req.RepoURL); err == nil {
			jobID = job.ID
			for _, f := range findings {
				_, _ = s.m.assets.InsertAuditFinding(db.AuditFinding{
					JobID: job.ID, TaskID: req.TaskID, File: f.File, Line: f.Line,
					Rule: f.Rule, Severity: f.Severity, Message: f.Message,
					Dataflow: f.Dataflow, Confidence: f.Confidence,
				})
			}
			_ = s.m.assets.FinishAuditJob(job.ID, "completed", commit, "")
		}
	}
	writeJSON(w, 200, map[string]any{"job_id": jobID, "commit_sha": commit, "findings": findings})
}

func (s *Server) auditJobFindings(w http.ResponseWriter, r *http.Request) {
	id := pathInt64(r, "id")
	if id <= 0 {
		writeErr(w, 400, "invalid job id")
		return
	}
	rows, err := s.m.assets.ListAuditFindings(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"findings": rows})
}

func (s *Server) listProtocols(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"protocols": protocols.Adapters()})
}

func (s *Server) vulndbVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, vulndb.Version())
}

func (s *Server) vulndbMatch(w http.ResponseWriter, r *http.Request) {
	banner := r.URL.Query().Get("q")
	if strings.TrimSpace(banner) == "" {
		writeErr(w, 400, "q is required")
		return
	}
	hits, err := vulndb.Match(banner)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"matches": hits})
}

func (s *Server) fofaPreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query    string `json:"query"`
		PageSize int    `json:"page_size"`
		MaxPages int    `json:"max_pages"`
		Approved bool   `json:"approved"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	prev, err := ingest.Query(r.Context(), ingest.FOFAConfig{
		Email: os.Getenv("FOFA_EMAIL"), Key: os.Getenv("FOFA_KEY"),
		PageSize: req.PageSize, MaxPages: req.MaxPages,
	}, req.Query)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Approved {
		ingest.Approve(prev)
	}
	writeJSON(w, 200, prev)
}

func (s *Server) c2Payload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ImplantID string `json:"implant_id"`
		Platform  string `json:"platform"`
		Callback  string `json:"callback_url"`
		Interval  int    `json:"interval_seconds"`
		Token     string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	art, err := c2.GeneratePayload(c2.PayloadSpec{
		ImplantID: req.ImplantID, Platform: req.Platform, Callback: req.Callback, Interval: req.Interval,
	}, req.Token)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, art)
}
