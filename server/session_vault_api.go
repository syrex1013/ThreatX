package server

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/traffic"
)

// registerSessionVaultRoutes wires the operator RAM-only SessionVault API.
func (s *Server) registerSessionVaultRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/session-vault", s.sessionVaultList)
	mux.HandleFunc("POST /api/tasks/{id}/session-vault", s.sessionVaultSync)
	mux.HandleFunc("DELETE /api/tasks/{id}/session-vault", s.sessionVaultDeleteAll)
	mux.HandleFunc("GET /api/tasks/{id}/session-vault/{role}", s.sessionVaultGet)
	mux.HandleFunc("POST /api/tasks/{id}/session-vault/{role}", s.sessionVaultSync)
	mux.HandleFunc("DELETE /api/tasks/{id}/session-vault/{role}", s.sessionVaultDelete)
}

func (s *Server) sessionVaultTask(w http.ResponseWriter, r *http.Request) (int64, bool) {
	pg := s.pg(w)
	if pg == nil {
		return 0, false
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad task id")
		return 0, false
	}
	if t, err := pg.GetTask(id); err != nil {
		writeErr(w, 500, err.Error())
		return 0, false
	} else if t == nil {
		writeErr(w, 404, "task not found")
		return 0, false
	}
	return id, true
}

type sessionVaultSyncReq struct {
	Role        string            `json:"role"`
	Origin      string            `json:"origin"`
	Cookies     map[string]string `json:"cookies"`
	Cookie      string            `json:"cookie"`
	Headers     map[string]string `json:"headers"`
	CSRF        map[string]string `json:"csrf"`
	ExpiresAt   string            `json:"expires_at"`
	ExpiresSecs int               `json:"expires_in_seconds"`
}

func parseVaultCookieHeader(raw string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(raw, ";") {
		name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name != "" {
			out[name] = strings.TrimSpace(val)
		}
	}
	return out
}

func (s *Server) sessionVaultSync(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.sessionVaultTask(w, r)
	if !ok {
		return
	}
	var req sessionVaultSyncReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if role := strings.TrimSpace(r.PathValue("role")); role != "" {
		req.Role = role
	}
	role, err := traffic.ValidateVaultRole(req.Role)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.Origin) == "" {
		writeErr(w, 400, "origin is required")
		return
	}
	cookies := map[string]string{}
	for k, v := range req.Cookies {
		cookies[k] = v
	}
	for k, v := range parseVaultCookieHeader(req.Cookie) {
		if _, exists := cookies[k]; !exists {
			cookies[k] = v
		}
	}
	var exp time.Time
	if strings.TrimSpace(req.ExpiresAt) != "" {
		if parsed, perr := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt)); perr == nil {
			exp = parsed
		} else {
			writeErr(w, 400, "expires_at must be RFC3339")
			return
		}
	} else if req.ExpiresSecs > 0 {
		exp = time.Now().Add(time.Duration(req.ExpiresSecs) * time.Second)
	}
	vault := s.m.SessionVault()
	if vault == nil {
		writeErr(w, 503, "session vault unavailable")
		return
	}
	meta, err := vault.Put(traffic.VaultSession{
		TaskID: taskID, Role: role, Origin: req.Origin, Cookies: cookies,
		Headers: req.Headers, CSRF: req.CSRF, ExpiresAt: exp,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Persist non-secret metadata only.
	if err := s.m.PG().UpsertSessionVaultMetadata(taskID, role, meta.Origin, meta.CookieNames, meta.HeaderNames, meta.ExpiresAt, "active"); err != nil {
		writeErr(w, 500, "persist session metadata: "+err.Error())
		return
	}
	writeJSON(w, 200, meta)
}

func (s *Server) sessionVaultList(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.sessionVaultTask(w, r)
	if !ok {
		return
	}
	metas := []traffic.VaultSessionMeta{}
	if vault := s.m.SessionVault(); vault != nil {
		metas = vault.Meta(taskID)
	}
	stored, err := s.m.PG().ListSessionVaultMetadata(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"roles": metas, "persisted_metadata": stored})
}

func (s *Server) sessionVaultGet(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.sessionVaultTask(w, r)
	if !ok {
		return
	}
	role := strings.TrimSpace(r.PathValue("role"))
	if role == "" {
		writeErr(w, 400, "role is required")
		return
	}
	if vault := s.m.SessionVault(); vault != nil {
		for _, m := range vault.Meta(taskID) {
			if m.Role == role {
				writeJSON(w, 200, m)
				return
			}
		}
	}
	stored, err := s.m.PG().ListSessionVaultMetadata(taskID)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	for _, m := range stored {
		if m.Role == role {
			out := traffic.VaultSessionMeta{
				TaskID: taskID, Role: m.Role, Origin: m.Origin, CookieNames: m.CookieNames,
				HeaderNames: m.HeaderNames, SyncedAt: m.SyncedAt, ExpiresAt: m.ExpiresAt,
				Status: "not_loaded", Expired: m.ExpiresAt != nil && !m.ExpiresAt.After(time.Now()),
			}
			writeJSON(w, 200, out)
			return
		}
	}
	writeErr(w, 404, "session role not found")
}

func (s *Server) sessionVaultDeleteAll(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.sessionVaultTask(w, r)
	if !ok {
		return
	}
	removed := 0
	if vault := s.m.SessionVault(); vault != nil {
		removed = vault.DeleteTask(taskID)
	}
	if err := s.m.PG().DeleteSessionVaultMetadata(taskID, ""); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": removed})
}

func (s *Server) sessionVaultDelete(w http.ResponseWriter, r *http.Request) {
	taskID, ok := s.sessionVaultTask(w, r)
	if !ok {
		return
	}
	role := strings.TrimSpace(r.PathValue("role"))
	if role == "" {
		writeErr(w, 400, "role is required")
		return
	}
	removed := false
	if vault := s.m.SessionVault(); vault != nil {
		removed = vault.Delete(taskID, role)
	}
	if err := s.m.PG().DeleteSessionVaultMetadata(taskID, role); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": removed, "role": role})
}

// sortedVaultNames is a small helper for deterministic tests/UI responses.
func sortedVaultNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var errSessionVaultInvalid = errors.New("invalid session vault request")
