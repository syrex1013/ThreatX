package server

import (
	"net/http"

	"github.com/syrex1013/ThreatX/db"
)

// yieldMetrics returns verified-finding yield per LLM profile and agent lane,
// per-vulnclass verification outcomes, and the global verification funnel.
// Attribution is task-level (see db/yield_metrics.go).
func (s *Server) yieldMetrics(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, map[string]any{
			"by_profile": []db.ProfileYield{}, "by_role": []db.RoleYield{},
			"by_vulnclass": []db.VulnClassYield{}, "funnel": db.VerificationFunnel{},
		})
		return
	}
	byProfile, err := pg.YieldByProfile()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	byRole, err := pg.YieldByRole()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	byClass, err := pg.YieldByVulnClass()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	funnel, err := pg.VerificationFunnelStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"by_profile": byProfile, "by_role": byRole,
		"by_vulnclass": byClass, "funnel": funnel,
	})
}
