package server

import (
	"net/http"
	"time"
)

// opsOverview serves GET /api/ops/overview: a compact JSON snapshot for the
// operator ops dashboard (verification funnel, yield, cost per profile, daily
// tokens, recent audit events, metrics exposition summary).
func (s *Server) opsOverview(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out := map[string]any{}
	if funnel, err := pg.VerificationFunnelStats(); err == nil {
		out["verification_funnel"] = funnel
	}
	if byProfile, err := pg.YieldByProfile(); err == nil {
		out["yield_by_profile"] = byProfile
	}
	if usage, err := pg.UsageByProfile(); err == nil {
		out["usage_by_profile"] = usage
	}
	if daily, err := pg.TokenDailyAll(14); err == nil {
		out["daily_tokens"] = daily
	}
	if events, err := pg.ListAuditEvents(15, 0); err == nil {
		out["recent_audit"] = events
	}
	if runs, err := pg.ListEvalRuns("", 5); err == nil {
		out["recent_eval_runs"] = runs
	}
	out["retention"] = s.retentionConfig()
	out["generated_at"] = time.Now().UTC().Format(time.RFC3339)
	writeJSON(w, 200, out)
}
