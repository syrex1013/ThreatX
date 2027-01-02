package server

import "net/http"

// registerCoreRoutes registers the core route group on mux.
func (s *Server) registerCoreRoutes(mux *http.ServeMux) {
	// Auth routes — exempt from JWT check (handled in requireAuth)
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("POST /api/auth/init", s.authInit)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/change-password", s.authChangePassword)
	mux.HandleFunc("GET /api/auth/oidc/login", s.oidcLogin)
	mux.HandleFunc("GET /api/auth/oidc/callback", s.oidcCallback)

	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("POST /api/a2a", s.a2aRPC) // A2A JSON-RPC endpoint (JWT via /api/ mux)
	mux.HandleFunc("GET /api/ready", s.ready)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/logs", s.getLogs)
	mux.HandleFunc("GET /api/logs/history", s.getLogsHistory)
	mux.HandleFunc("GET /api/logs/stream", s.streamLogs)
	mux.HandleFunc("GET /api/ui/events", s.streamUIEvents)
	s.registerNotificationRoutes(mux)
}
