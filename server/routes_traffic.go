package server

import "net/http"

// registerTrafficRoutes registers the traffic capture, replay and rewrite/hook rules route group on mux.
func (s *Server) registerTrafficRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/traffic", s.getTraffic)
	mux.HandleFunc("GET /api/traffic/hosts", s.getTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic", s.deleteTraffic)
	mux.HandleFunc("DELETE /api/traffic/hosts", s.deleteTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic/all", s.deleteAllTraffic)
	mux.HandleFunc("GET /api/traffic/exchange", s.getTrafficExchange)
	mux.HandleFunc("GET /api/traffic/stream", s.getTrafficStream)
	mux.HandleFunc("GET /api/traffic/blob", s.getTrafficBlob)
	mux.HandleFunc("POST /api/traffic/ingest", s.ingestTraffic)
	mux.HandleFunc("POST /api/traffic/replay", s.replayTraffic)
	mux.HandleFunc("POST /api/traffic/import/har", s.importTrafficHAR)
	mux.HandleFunc("GET /api/traffic/export/har", s.exportTrafficHAR)

	// capture-proxy rewrite rule management (stored and compiled; not applied by the proxy yet)
	mux.HandleFunc("GET /api/traffic/rewrite-rules", s.rewriteListRules)
	mux.HandleFunc("POST /api/traffic/rewrite-rules", s.rewriteCreateRule)
	mux.HandleFunc("PUT /api/traffic/rewrite-rules/{id}", s.rewriteUpdateRule)
	mux.HandleFunc("DELETE /api/traffic/rewrite-rules/{id}", s.rewriteDeleteRule)
	mux.HandleFunc("POST /api/traffic/rewrite-rules/{id}/toggle", s.rewriteToggleRule)

	// capture-proxy constrained Go tampering hooks (P4.2, operator-only, opt-in via THREATX_TAMPER_HOOKS_ENABLED)
	mux.HandleFunc("GET /api/traffic/hooks", s.tamperListHooks)
	mux.HandleFunc("POST /api/traffic/hooks", s.tamperCreateHook)
	mux.HandleFunc("PUT /api/traffic/hooks/{id}", s.tamperUpdateHook)
	mux.HandleFunc("DELETE /api/traffic/hooks/{id}", s.tamperDeleteHook)
	mux.HandleFunc("POST /api/traffic/hooks/{id}/toggle", s.tamperToggleHook)
	mux.HandleFunc("GET /api/traffic/hooks/{id}/versions", s.tamperListHookVersions)
	mux.HandleFunc("POST /api/traffic/hooks/{id}/rollback", s.tamperRollbackHook)
	mux.HandleFunc("POST /api/traffic/hooks/dry-run", s.tamperDryRunHook)

	// capture-proxy auto-refreshing auth sessions (operator-only; 401/403 spike monitor + refresh scripts)
	mux.HandleFunc("GET /api/traffic/auth-sessions", s.authSessionList)
	mux.HandleFunc("POST /api/traffic/auth-sessions", s.authSessionCreate)
	mux.HandleFunc("PUT /api/traffic/auth-sessions/{id}", s.authSessionUpdate)
	mux.HandleFunc("DELETE /api/traffic/auth-sessions/{id}", s.authSessionDelete)
	mux.HandleFunc("POST /api/traffic/auth-sessions/{id}/toggle", s.authSessionToggle)
	mux.HandleFunc("POST /api/traffic/auth-sessions/{id}/refresh", s.authSessionRefresh)
}
