package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

func (s *Server) registerChainRunRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/chain-runs", s.listChainRuns)
	mux.HandleFunc("POST /api/tasks/{id}/chain-runs", s.createChainRun)
	mux.HandleFunc("GET /api/chain-runs/{id}", s.getChainRun)
	mux.HandleFunc("POST /api/chain-runs/{id}/start", s.startChainRun)
	mux.HandleFunc("POST /api/chain-runs/{id}/advance", s.advanceChainRun)
	mux.HandleFunc("POST /api/chain-runs/{id}/status", s.updateChainRunStatus)
}

func chainRunID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad id")
		return 0, false
	}
	return id, true
}

func (s *Server) listChainRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := chainRunID(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := pg.ListChainRuns(taskID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"chain_runs": runs})
}

func (s *Server) createChainRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := chainRunID(w, r)
	if !ok {
		return
	}
	var req struct {
		ChainID  string              `json:"chain_id"`
		Name     string              `json:"name"`
		Summary  string              `json:"summary"`
		Severity string              `json:"severity"`
		Steps    []db.ChainStepState `json:"steps"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "name is required")
		return
	}
	if len(req.Steps) == 0 {
		writeErr(w, 400, "steps are required")
		return
	}
	run, err := pg.CreateChainRun(taskID, req.ChainID, req.Name, req.Summary, req.Severity, req.Steps)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			writeErr(w, 404, "task not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.auditRequest(r, "chain_run.create", strconv.FormatInt(run.ID, 10), map[string]any{"task_id": taskID, "chain_id": run.ChainID, "steps": len(run.Steps)})
	writeJSON(w, 201, map[string]any{"chain_run": run})
}

func (s *Server) getChainRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := chainRunID(w, r)
	if !ok {
		return
	}
	run, err := pg.GetChainRun(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "chain run not found")
		return
	}
	writeJSON(w, 200, map[string]any{"chain_run": run})
}

func (s *Server) startChainRun(w http.ResponseWriter, r *http.Request) {
	s.chainRunAction(w, r, "start")
}

func (s *Server) updateChainRunStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "pause", "resume", "cancel", "replay":
		s.chainRunAction(w, r, action)
	default:
		writeErr(w, 400, "action must be pause, resume, cancel or replay")
	}
}

func (s *Server) chainRunAction(w http.ResponseWriter, r *http.Request, action string) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := chainRunID(w, r)
	if !ok {
		return
	}
	run, err := pg.ChainRunTransition(id, action)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "chain run not found")
		return
	}
	s.auditRequest(r, "chain_run."+action, strconv.FormatInt(id, 10), map[string]any{"status": run.Status})
	writeJSON(w, 200, map[string]any{"chain_run": run})
}

func (s *Server) advanceChainRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := chainRunID(w, r)
	if !ok {
		return
	}
	var req struct {
		StepIndex        int             `json:"step_index"`
		Status           string          `json:"status"`
		Evidence         string          `json:"evidence"`
		CapabilityGained string          `json:"capability_gained"`
		ProofArtifact    json.RawMessage `json:"proof_artifact"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	run, err := pg.ChainStepAdvance(id, req.StepIndex, req.Status, req.Evidence, req.CapabilityGained, req.ProofArtifact)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if run == nil {
		writeErr(w, 404, "chain run not found")
		return
	}
	s.auditRequest(r, "chain_run.advance", strconv.FormatInt(id, 10), map[string]any{
		"step_index": req.StepIndex, "status": req.Status, "capability_gained": req.CapabilityGained,
	})
	writeJSON(w, 200, map[string]any{"chain_run": run})
}
