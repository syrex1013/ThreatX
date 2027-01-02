package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/syrex1013/ThreatX/db"
)

func TestRoleAllowsMatrix(t *testing.T) {
	cases := []struct {
		role, method, path string
		want               bool
	}{
		{db.RoleAdmin, http.MethodDelete, "/api/tokens/1", true},
		{db.RoleOperator, http.MethodGet, "/api/tasks", true},
		{db.RoleOperator, http.MethodPost, "/api/tasks", true},
		{db.RoleOperator, http.MethodGet, "/api/users", false},
		{db.RoleOperator, http.MethodPost, "/api/users", false},
		{db.RoleOperator, http.MethodPost, "/api/tokens", false},
		{db.RoleOperator, http.MethodGet, "/api/audit/events", false},
		{db.RoleOperator, http.MethodPut, "/api/settings", false},
		{db.RoleOperator, http.MethodGet, "/api/settings", true},
		{db.RoleOperator, http.MethodPost, "/api/gc", false},
		{db.RoleOperator, http.MethodPost, "/api/c2/smoke", false},
		{db.RoleReadonly, http.MethodGet, "/api/tasks", true},
		{db.RoleReadonly, http.MethodHead, "/api/tasks", true},
		{db.RoleReadonly, http.MethodPost, "/api/chat", false},
		{db.RoleReadonly, http.MethodDelete, "/api/tasks/1", false},
	}
	for _, tc := range cases {
		if got := roleAllows(tc.role, tc.method, tc.path); got != tc.want {
			t.Errorf("roleAllows(%s,%s,%s) = %v, want %v", tc.role, tc.method, tc.path, got, tc.want)
		}
	}
}

func TestUserRBACAndAPITokens(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()

	hash, _ := bcrypt.GenerateFromPassword([]byte("correct-horse-battery"), bcrypt.DefaultCost)
	u, err := m.pg.CreateUser("ro-user", string(hash), db.RoleReadonly)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.pg.DeleteUser(u.ID)
		_, _ = m.pg.Exec(`DELETE FROM audit_events WHERE actor IN ('ro-user','administrator') AND target IN ('ro-user','rbac-token')`)
	})

	// Login as the users-table account.
	body := `{"username":"ro-user","password":"correct-horse-battery"}`
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.login(w, req, m.pg.GetSetting)
	if w.Code != 200 {
		t.Fatalf("user login: %d %s", w.Code, w.Body)
	}
	var loginResp struct {
		Token string `json:"token"`
		Role  string `json:"role"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &loginResp); err != nil || loginResp.Token == "" || loginResp.Role != db.RoleReadonly {
		t.Fatalf("login response: %s (%v)", w.Body, err)
	}

	// Middleware enforces read-only on writes and allows reads.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/test", func(w http.ResponseWriter, r *http.Request) {
		id, _ := identityFrom(r.Context())
		writeJSON(w, 200, map[string]any{"user": id.Username, "role": id.Role})
	})
	mux.HandleFunc("POST /api/test", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]any{"ok": true}) })
	h := s.requireAuth(mux)
	do := func(method, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/test", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		return rr
	}
	if rr := do(http.MethodGet, loginResp.Token); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"role":"readonly"`) {
		t.Fatalf("readonly GET: %d %s", rr.Code, rr.Body)
	}
	if rr := do(http.MethodPost, loginResp.Token); rr.Code != 403 {
		t.Fatalf("readonly POST: %d %s", rr.Code, rr.Body)
	}

	// Admin creates an API token for the user through the handler; readonly role.
	admin := httptest.NewRequest(http.MethodPost, "/api/tokens", strings.NewReader(`{"name":"rbac-token","role":"readonly","user_id":`+itoa64(u.ID)+`}`))
	admin = admin.WithContext(context.WithValue(admin.Context(), identityKey{}, Identity{Username: authUsername, Role: db.RoleAdmin, Kind: "session"}))
	aw := httptest.NewRecorder()
	s.createToken(aw, admin)
	if aw.Code != 201 {
		t.Fatalf("create token: %d %s", aw.Code, aw.Body)
	}
	var tokResp struct {
		Secret string `json:"secret"`
		Token  struct {
			ID int64 `json:"id"`
		} `json:"token"`
	}
	if err := json.Unmarshal(aw.Body.Bytes(), &tokResp); err != nil || !strings.HasPrefix(tokResp.Secret, "tx_") {
		t.Fatalf("token response: %s (%v)", aw.Body, err)
	}
	if rr := do(http.MethodGet, tokResp.Secret); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"user":"ro-user"`) {
		t.Fatalf("token GET: %d %s", rr.Code, rr.Body)
	}
	if rr := do(http.MethodPost, tokResp.Secret); rr.Code != 403 {
		t.Fatalf("token POST: %d %s", rr.Code, rr.Body)
	}
	// Revoke then the token fails authentication.
	rw := httptest.NewRecorder()
	revoke := httptest.NewRequest(http.MethodDelete, "/api/tokens/"+itoa64(tokResp.Token.ID), nil)
	revoke.SetPathValue("id", itoa64(tokResp.Token.ID))
	revoke = revoke.WithContext(context.WithValue(revoke.Context(), identityKey{}, Identity{Username: authUsername, Role: db.RoleAdmin}))
	s.revokeToken(rw, revoke)
	if rw.Code != 200 {
		t.Fatalf("revoke: %d %s", rw.Code, rw.Body)
	}
	if rr := do(http.MethodGet, tokResp.Secret); rr.Code != 401 {
		t.Fatalf("revoked token GET: %d %s", rr.Code, rr.Body)
	}

	// Audit log recorded the token create/revoke and login.
	events, err := m.pg.ListAuditEvents(50, 0)
	if err != nil {
		t.Fatal(err)
	}
	seenCreate, seenRevoke := false, false
	for _, e := range events {
		if e.Action == "token.create" && e.Actor == authUsername {
			seenCreate = true
		}
		if e.Action == "token.revoke" {
			seenRevoke = true
		}
	}
	if !seenCreate || !seenRevoke {
		t.Fatalf("audit events missing token actions: %+v", events)
	}
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
