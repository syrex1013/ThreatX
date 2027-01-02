package server

import (
	"net/http"
	"strconv"
)

// taskCoverageAdvisor serves GET /api/tasks/{id}/coverage/advisor.
func (s *Server) taskCoverageAdvisor(w http.ResponseWriter, r *http.Request) {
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
	if task, err := pg.GetTask(tid); err != nil || task == nil {
		writeErr(w, 404, "task not found")
		return
	}
	advice, err := pg.Assets().CoverageAdvice(tid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, advice)
}
