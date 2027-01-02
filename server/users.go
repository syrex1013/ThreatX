package server

import (
	"fmt"
	"log/slog"

	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/syrex1013/ThreatX/db"
)

// auditEvent writes one global audit row; it never fails the caller.
func (s *Server) auditEvent(actor, role, action, target string, detail any) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if actor == "" {
		actor = "system"
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		raw = []byte(`{}`)
	}
	if err := s.m.pg.RecordAudit(db.AuditEvent{Actor: actor, Role: role, Action: action, Target: target, Detail: raw}); err != nil {
		slog.Info(fmt.Sprintf("[audit] record %s failed: %v", action, err))
	}
}

func (s *Server) auditRequest(r *http.Request, action, target string, detail any) {
	id, _ := identityFrom(r.Context())
	s.auditEvent(id.Username, id.Role, action, target, detail)
}

func (s *Server) registerUserRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/users", s.listUsers)
	mux.HandleFunc("POST /api/users", s.createUser)
	mux.HandleFunc("PATCH /api/users/{id}", s.updateUser)
	mux.HandleFunc("DELETE /api/users/{id}", s.deleteUser)
	mux.HandleFunc("GET /api/tokens", s.listTokens)
	mux.HandleFunc("POST /api/tokens", s.createToken)
	mux.HandleFunc("DELETE /api/tokens/{id}", s.revokeToken)
	mux.HandleFunc("GET /api/audit/events", s.listAuditEvents)
	mux.HandleFunc("GET /api/users/{id}/engagements", s.getUserEngagements)
	mux.HandleFunc("PUT /api/users/{id}/engagements", s.setUserEngagements)
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListUsers()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"users": users})
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	username, ok := db.NormalizeUsername(req.Username)
	if !ok {
		writeErr(w, 400, "username must be 3-64 chars of letters, digits, '.', '_' or '-'")
		return
	}
	if username == authUsername {
		writeErr(w, 409, "administrator is the built-in account")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = db.RoleReadonly
	}
	if !db.ValidRole(role) {
		writeErr(w, 400, "role must be admin, operator or readonly")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	u, err := pg.CreateUser(username, string(hash), role)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "duplicate") || strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeErr(w, 409, "username already exists")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.auditRequest(r, "user.create", u.Username, map[string]any{"user_id": u.ID, "role": u.Role})
	writeJSON(w, 201, map[string]any{"user": u})
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad user id")
		return
	}
	target, err := pg.UserByID(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if target == nil {
		writeErr(w, 404, "user not found")
		return
	}
	if target.Username == authUsername {
		writeErr(w, 409, "the built-in administrator account is managed through /api/auth/change-password")
		return
	}
	var req struct {
		Role                 *string `json:"role"`
		Disabled             *bool   `json:"disabled"`
		Password             *string `json:"password"`
		EngagementRestricted *bool   `json:"engagement_restricted"`
		EngagementIDs        []int64 `json:"engagement_ids"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	demotesAdmin := target.Role == db.RoleAdmin && !target.Disabled &&
		((req.Role != nil && *req.Role != db.RoleAdmin) || (req.Disabled != nil && *req.Disabled))
	if demotesAdmin {
		n, err := pg.CountEnabledAdmins()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n <= 1 {
			writeErr(w, 409, "cannot disable or demote the last enabled admin")
			return
		}
	}
	if req.Role != nil {
		if !db.ValidRole(*req.Role) {
			writeErr(w, 400, "role must be admin, operator or readonly")
			return
		}
		if err := pg.UpdateUserRole(id, *req.Role); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Disabled != nil {
		if err := pg.SetUserDisabled(id, *req.Disabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Password != nil {
		if msg := validatePassword(*req.Password); msg != "" {
			writeErr(w, 400, msg)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeErr(w, 500, "Password encryption failed")
			return
		}
		if err := pg.SetUserPassword(id, string(hash)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	updated, err := pg.UserByID(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.EngagementRestricted != nil || req.EngagementIDs != nil {
		restricted := target.Username != authUsername
		if req.EngagementRestricted != nil {
			restricted = *req.EngagementRestricted
		}
		ids := req.EngagementIDs
		if req.EngagementIDs == nil {
			_, existing, _ := pg.UserEngagementScope(id)
			ids = existing
		}
		if err := pg.SetUserEngagementScope(id, restricted, ids); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	s.auditRequest(r, "user.update", target.Username, map[string]any{
		"user_id": id, "role": req.Role != nil, "disabled": req.Disabled != nil, "password": req.Password != nil,
	})
	writeJSON(w, 200, map[string]any{"user": updated})
}

func (s *Server) getUserEngagements(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad user id")
		return
	}
	u, err := pg.UserByID(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if u == nil {
		writeErr(w, 404, "user not found")
		return
	}
	restricted, ids, err := pg.UserEngagementScope(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"restricted": restricted, "engagement_ids": ids})
}

func (s *Server) setUserEngagements(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad user id")
		return
	}
	u, err := pg.UserByID(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if u == nil {
		writeErr(w, 404, "user not found")
		return
	}
	var req struct {
		Restricted    bool    `json:"restricted"`
		EngagementIDs []int64 `json:"engagement_ids"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if err := pg.SetUserEngagementScope(id, req.Restricted, req.EngagementIDs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.auditRequest(r, "user.engagements", u.Username, map[string]any{"restricted": req.Restricted, "engagement_ids": req.EngagementIDs})
	writeJSON(w, 200, map[string]any{"restricted": req.Restricted, "engagement_ids": req.EngagementIDs})
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad user id")
		return
	}
	target, err := pg.UserByID(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if target == nil {
		writeErr(w, 404, "user not found")
		return
	}
	if target.Username == authUsername {
		writeErr(w, 409, "the built-in administrator account cannot be deleted")
		return
	}
	if target.Role == db.RoleAdmin && !target.Disabled {
		n, err := pg.CountEnabledAdmins()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n <= 1 {
			writeErr(w, 409, "cannot delete the last enabled admin")
			return
		}
	}
	if err := pg.DeleteUser(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "user not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.auditRequest(r, "user.delete", target.Username, map[string]any{"user_id": id})
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tokens, err := pg.ListAPITokens()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"tokens": tokens})
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name          string `json:"name"`
		Role          string `json:"role"`
		UserID        int64  `json:"user_id"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		writeErr(w, 400, "name is required (1-100 chars)")
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = db.RoleReadonly
	}
	if !db.ValidRole(role) {
		writeErr(w, 400, "role must be admin, operator or readonly")
		return
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > 3650 {
		writeErr(w, 400, "expires_in_days must be between 0 and 3650")
		return
	}
	id, _ := identityFrom(r.Context())
	userID := req.UserID
	if userID <= 0 {
		userID = id.UserID
	}
	if userID <= 0 {
		owner, err := pg.UserByUsername(id.Username)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if owner != nil {
			userID = owner.ID
		}
	}
	if userID <= 0 {
		writeErr(w, 400, "user_id is required")
		return
	}
	owner, err := pg.UserByID(userID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if owner == nil || owner.Disabled {
		writeErr(w, 404, "token owner not found or disabled")
		return
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		writeErr(w, 500, "token generation failed")
		return
	}
	plain := apiTokenPrefix + hex.EncodeToString(buf)
	sum := sha256.Sum256([]byte(plain))
	var expiresAt *time.Time
	if req.ExpiresInDays > 0 {
		t := time.Now().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}
	tok, err := pg.CreateAPIToken(userID, name, hex.EncodeToString(sum[:]), role, expiresAt)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tok.Username = owner.Username
	s.auditRequest(r, "token.create", name, map[string]any{"token_id": tok.ID, "user_id": userID, "role": role, "expires_in_days": req.ExpiresInDays})
	writeJSON(w, 201, map[string]any{"token": tok, "secret": plain})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad token id")
		return
	}
	if err := pg.RevokeAPIToken(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "token not found or already revoked")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.auditRequest(r, "token.revoke", strconv.FormatInt(id, 10), map[string]any{"token_id": id})
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	events, err := pg.ListAuditEvents(limit, before)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": events})
}
