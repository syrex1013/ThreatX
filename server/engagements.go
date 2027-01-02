package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

func (s *Server) engagementStore() *db.EngagementStore {
	if s.m.pg == nil {
		return nil
	}
	return s.m.pg.Engagements()
}

func parseEngagementID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid id")
		return 0, false
	}
	return id, true
}

func writeEngagementStoreErr(w http.ResponseWriter, err error) {
	if errors.Is(err, db.ErrEngagementNotFound) {
		writeErr(w, http.StatusNotFound, "engagement not found")
		return
	}
	if errors.Is(err, db.ErrEngagementHasTasks) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, db.ErrEngagementInvalid) {
		msg := err.Error()
		if strings.Contains(msg, "engagement name cannot be empty") {
			writeErr(w, http.StatusBadRequest, "engagement name cannot be empty")
			return
		}
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

// =====================================================================
// GET /api/engagements
// =====================================================================

func (s *Server) listEngagements(w http.ResponseWriter, r *http.Request) {
	es := s.engagementStore()
	if es == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	list, err := es.ListEngagements()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if id, ok := identityFrom(r.Context()); ok && id.Restricted && id.Role != db.RoleAdmin {
		filtered := list[:0]
		for _, e := range list {
			if id.allowsEngagement(e.ID) {
				filtered = append(filtered, e)
			}
		}
		list = filtered
	}
	writeJSON(w, 200, list)
}

// =====================================================================
// POST /api/engagements
// =====================================================================

func (s *Server) createEngagement(w http.ResponseWriter, r *http.Request) {
	es := s.engagementStore()
	if es == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Name              string  `json:"name"`
		Description       string  `json:"description"`
		Status            string  `json:"status"`
		HackerOneUsername string  `json:"hackerone_username"`
		BugBounty         bool    `json:"bug_bounty"`
		ProgramURL        string  `json:"program_url"`
		BugcrowdUsername  string  `json:"bugcrowd_username"`
		StartsOn          *string `json:"starts_on"`
		EndsOn            *string `json:"ends_on"`
		CompanyIDs        []int64 `json:"company_ids"`
	}
	if !decodeCompanyMutationRequest(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "engagement name cannot be empty")
		return
	}
	e, err := es.CreateEngagement(db.EngagementInput{Name: req.Name, Description: req.Description, Status: req.Status, HackerOneUsername: req.HackerOneUsername, BugcrowdUsername: req.BugcrowdUsername, BugBounty: req.BugBounty, ProgramURL: req.ProgramURL, StartsOn: req.StartsOn, EndsOn: req.EndsOn, CompanyIDs: req.CompanyIDs})
	if err != nil {
		writeEngagementStoreErr(w, err)
		return
	}
	if e.BugBounty && e.ProgramURL != "" {
		s.fetchProgramIntoEngagement(r.Context(), e.ID)
		if reloaded, rerr := es.GetEngagement(e.ID); rerr == nil && reloaded != nil {
			e = reloaded
		}
	}
	s.seedBugBountyCredentialsForEngagement(r.Context(), e)
	writeJSON(w, 200, e)
}

// =====================================================================
// GET /api/engagements/{id}
// =====================================================================

func (s *Server) getEngagement(w http.ResponseWriter, r *http.Request) {
	es := s.engagementStore()
	if es == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseEngagementID(w, r)
	if !ok {
		return
	}
	e, err := es.GetEngagement(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if e == nil {
		writeErr(w, 404, "engagement not found")
		return
	}
	writeJSON(w, 200, e)
}

// =====================================================================
// PATCH /api/engagements/{id}
// =====================================================================

func (s *Server) updateEngagement(w http.ResponseWriter, r *http.Request) {
	es := s.engagementStore()
	if es == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseEngagementID(w, r)
	if !ok {
		return
	}
	var req struct {
		Name              string  `json:"name"`
		Description       string  `json:"description"`
		Status            string  `json:"status"`
		HackerOneUsername string  `json:"hackerone_username"`
		BugBounty         bool    `json:"bug_bounty"`
		ProgramURL        string  `json:"program_url"`
		BugcrowdUsername  string  `json:"bugcrowd_username"`
		StartsOn          *string `json:"starts_on"`
		EndsOn            *string `json:"ends_on"`
	}
	if !decodeCompanyMutationRequest(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "engagement name cannot be empty")
		return
	}
	before, _ := es.GetEngagement(id)
	e, err := es.UpdateEngagement(id, db.EngagementInput{Name: req.Name, Description: req.Description, Status: req.Status, HackerOneUsername: req.HackerOneUsername, BugcrowdUsername: req.BugcrowdUsername, BugBounty: req.BugBounty, ProgramURL: req.ProgramURL, StartsOn: req.StartsOn, EndsOn: req.EndsOn})
	if err != nil {
		writeEngagementStoreErr(w, err)
		return
	}
	if before != nil && (before.ProgramURL != e.ProgramURL || before.BugBounty != e.BugBounty) && e.BugBounty && e.ProgramURL != "" {
		s.fetchProgramIntoEngagement(r.Context(), e.ID)
		if reloaded, rerr := es.GetEngagement(e.ID); rerr == nil && reloaded != nil {
			e = reloaded
		}
	}
	s.seedBugBountyCredentialsForEngagement(r.Context(), e)
	writeJSON(w, 200, e)
}

// POST /api/engagements/{id}/program/refetch
func (s *Server) refetchEngagementProgram(w http.ResponseWriter, r *http.Request) {
	es := s.engagementStore()
	if es == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseEngagementID(w, r)
	if !ok {
		return
	}
	e, err := es.GetEngagement(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if e == nil {
		writeErr(w, 404, "engagement not found")
		return
	}
	if !e.BugBounty || e.ProgramURL == "" {
		writeErr(w, 400, "no program URL configured")
		return
	}
	s.fetchProgramIntoEngagement(r.Context(), id)
	reloaded, err := es.GetEngagement(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, reloaded)
}

// =====================================================================
// DELETE /api/engagements/{id}
// =====================================================================

func (s *Server) deleteEngagement(w http.ResponseWriter, r *http.Request) {
	es := s.engagementStore()
	if es == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseEngagementID(w, r)
	if !ok {
		return
	}
	if err := es.DeleteEngagement(id); err != nil {
		writeEngagementStoreErr(w, err)
		return
	}
	s.m.clearTaskEngagement(id)
	writeJSON(w, 200, map[string]any{"deleted": 1})
}

// =====================================================================
// PUT /api/engagements/{id}/companies
// =====================================================================

func (s *Server) setEngagementCompanies(w http.ResponseWriter, r *http.Request) {
	es := s.engagementStore()
	if es == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseEngagementID(w, r)
	if !ok {
		return
	}
	var req struct {
		CompanyIDs []int64 `json:"company_ids"`
	}
	if !decodeCompanyMutationRequest(w, r, &req) {
		return
	}
	e, err := es.SetEngagementCompanies(id, req.CompanyIDs)
	if err != nil {
		writeEngagementStoreErr(w, err)
		return
	}
	writeJSON(w, 200, e)
}

// =====================================================================
// POST /api/engagements/{id}/tasks
// =====================================================================

func (s *Server) assignEngagementTasks(w http.ResponseWriter, r *http.Request) {
	es := s.engagementStore()
	if es == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseEngagementID(w, r)
	if !ok {
		return
	}
	var req struct {
		TaskIDs []int64 `json:"task_ids"`
	}
	if !decodeCompanyMutationRequest(w, r, &req) {
		return
	}
	assigned, err := es.AssignTasks(id, req.TaskIDs)
	if err != nil {
		writeEngagementStoreErr(w, err)
		return
	}
	if eng, gerr := es.GetEngagement(id); gerr == nil && eng != nil {
		for _, taskID := range req.TaskIDs {
			s.seedBugBountyCredentialsForTask(r.Context(), taskID, eng)
		}
	}
	engID := id
	s.m.refreshTaskEngagement(req.TaskIDs, &engID)
	writeJSON(w, 200, map[string]any{"engagement_id": id, "assigned": assigned})
}

// =====================================================================
// DELETE /api/engagements/{id}/tasks/{taskId}
// =====================================================================

func (s *Server) unassignEngagementTask(w http.ResponseWriter, r *http.Request) {
	es := s.engagementStore()
	if es == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, ok := parseEngagementID(w, r)
	if !ok {
		return
	}
	taskID, err := strconv.ParseInt(r.PathValue("taskId"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	e, err := es.GetEngagement(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if e == nil {
		writeErr(w, 404, "engagement not found")
		return
	}
	if _, err := es.AssignTasks(0, []int64{taskID}); err != nil {
		writeEngagementStoreErr(w, err)
		return
	}
	if engID, derr := es.EngagementIDForTask(taskID); derr == nil {
		s.m.refreshTaskEngagement([]int64{taskID}, engID)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
