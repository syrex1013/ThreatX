package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

func (s *Server) registerProgressionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/progression", s.taskProgression)
}

func (s *Server) taskProgression(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	st, err := pg.ComputeProgression(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// regressProgressionAfterFinding recomputes the progression stage (computed
// deterministically on read) and reopens any goal that depended solely on a
// finding that was dismissed/false_positive or retested fixed.
func (s *Server) regressProgressionAfterFinding(ctx context.Context, findingID int64, reason string) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	reopened, found, err := s.m.pg.ReopenGoalsForFinding(ctx, findingID, reason)
	if err != nil {
		slog.Info("[progression] goal reopen failed", "finding_id", findingID, "err", err)
		return
	}
	if !found {
		return
	}
	f, _ := s.m.pg.GetFinding(findingID)
	if f == nil || f.TaskID == nil {
		return
	}
	if st, err := s.m.pg.ComputeProgression(ctx, *f.TaskID); err == nil && st != nil {
		if t, ok := s.m.Task(fmt.Sprint(*f.TaskID)); ok {
			if s.engine != nil {
				s.engine.emitActivity(t, db.Activity{
					Worker: "system", Kind: "text",
					Summary: fmt.Sprintf("progression regression (%s): stage=%s, reopened %d goal(s)", reason, st.Stage, reopened),
				})
			}
			if reopened > 0 {
				t.Notify()
			}
		}
	}
}

// regressionReasonForStatus maps finding dispositions that invalidate proof.
func regressionReasonForStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case db.FindingFalsePositive:
		return "finding marked false_positive"
	case db.FindingIgnored:
		return "finding dismissed/ignored"
	case db.FindingDuplicate:
		return "finding marked duplicate"
	case db.FindingFixed:
		return "finding marked fixed"
	}
	return ""
}
