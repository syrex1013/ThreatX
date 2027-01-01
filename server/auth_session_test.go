package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/traffic"
)

func TestParseAuthRefreshOutput(t *testing.T) {
	creds, err := parseAuthRefreshOutput([]byte("logging in...\n{\"cookies\":{\"sid\":\"fresh\"},\"headers\":{\"Authorization\":\"Bearer x\"}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if creds.Cookies["sid"] != "fresh" || creds.Headers["Authorization"] != "Bearer x" {
		t.Fatalf("creds = %+v", creds)
	}

	// Playwright-style cookie array and raw Cookie header.
	creds, err = parseAuthRefreshOutput([]byte(`{"cookies":[{"name":"sid","value":"p1"},{"name":"csrf","value":"c1"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if creds.Cookies["sid"] != "p1" || creds.Cookies["csrf"] != "c1" {
		t.Fatalf("playwright cookies = %+v", creds)
	}
	creds, err = parseAuthRefreshOutput([]byte(`{"cookie":"a=1; b=2"}`))
	if err != nil {
		t.Fatal(err)
	}
	if creds.Cookies["a"] != "1" || creds.Cookies["b"] != "2" {
		t.Fatalf("raw cookie = %+v", creds)
	}

	if _, err := parseAuthRefreshOutput([]byte(`{"headers":{"Host":"evil"}}`)); err == nil {
		t.Fatal("forbidden header must be refused")
	}
	if _, err := parseAuthRefreshOutput([]byte("not json")); err == nil {
		t.Fatal("non-JSON output must fail")
	}
}

func TestJSONPathString(t *testing.T) {
	var doc any
	if err := json.Unmarshal([]byte(`{"data":{"token":"jwt","items":[{"id":"a"},{"id":"b"}]},"n":3}`), &doc); err != nil {
		t.Fatal(err)
	}
	if v, ok := jsonPathString(doc, "data.token"); !ok || v != "jwt" {
		t.Fatalf("data.token = %q %v", v, ok)
	}
	if v, ok := jsonPathString(doc, "data.items[1].id"); !ok || v != "b" {
		t.Fatalf("data.items[1].id = %q %v", v, ok)
	}
	if _, ok := jsonPathString(doc, "data.items[5].id"); ok {
		t.Fatal("out-of-range index must fail")
	}
}

func TestValidateAuthRefreshSpec(t *testing.T) {
	if err := validateAuthRefreshSpec(authRefreshSpec{Kind: "http", URL: "https://api.example.test/refresh"}); err != nil {
		t.Fatal(err)
	}
	if err := validateAuthRefreshSpec(authRefreshSpec{Kind: "http", URL: "file:///etc/passwd"}); err == nil {
		t.Fatal("non-http URL must fail")
	}
	if err := validateAuthRefreshSpec(authRefreshSpec{Kind: "http", URL: "https://api.example.test/", Headers: map[string]string{"Host": "evil"}}); err == nil {
		t.Fatal("forbidden header must fail")
	}
	if err := validateAuthRefreshSpec(authRefreshSpec{Kind: "script", Code: "print(1)"}); err != nil {
		t.Fatal(err)
	}
	if err := validateAuthRefreshSpec(authRefreshSpec{Kind: "script"}); err == nil {
		t.Fatal("empty script must fail")
	}
	if err := validateAuthRefreshSpec(authRefreshSpec{Kind: "playwright", Code: "x"}); err == nil {
		t.Fatal("unknown kind must fail")
	}
}

func TestRunAuthRefreshScriptAndHTTP(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}

	// Script kind: /bin/sh reads the state JSON on stdin and prints a log line
	// plus the JSON result.
	code := "state=$(cat)\ncase \"$state\" in *\"api.example.test\"*) printf '%s\\n' '{\"cookies\":{\"sid\":\"new\"},\"headers\":{\"Authorization\":\"Bearer fresh\"}}' ;; *) echo 'missing host' >&2; exit 1 ;; esac\n"
	rule := traffic.NormalizeAuthSessionRule(traffic.AuthSessionRule{
		ID: 1, Name: "app", Enabled: true, Host: "api.example.test", TimeoutSeconds: 10,
		Refresh: json.RawMessage(`{"kind":"script","interpreter":"/bin/sh","code":` + string(mustJSON(code)) + `}`),
	})
	creds, err := s.runAuthRefresh(context.Background(), rule, traffic.AuthCreds{Cookies: map[string]string{"sid": "old"}})
	if err != nil {
		t.Fatal(err)
	}
	if creds.Cookies["sid"] != "new" || creds.Headers["Authorization"] != "Bearer fresh" {
		t.Fatalf("script creds = %+v", creds)
	}

	// HTTP kind: Set-Cookie plus a JSON token extracted by path.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer old" {
			http.Error(w, "missing current session", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "fresh", Path: "/"})
		json.NewEncoder(w).Encode(map[string]any{"token": "jwt-fresh"})
	}))
	t.Cleanup(target.Close)
	rule.Refresh = json.RawMessage(fmt.Sprintf(`{"kind":"http","url":%q,"method":"POST","extract":{"Authorization":"token"}}`, target.URL))
	creds, err = s.runAuthRefresh(context.Background(), rule, traffic.AuthCreds{Headers: map[string]string{"Authorization": "Bearer old"}})
	if err != nil {
		t.Fatal(err)
	}
	if creds.Cookies["sid"] != "fresh" || creds.Headers["Authorization"] != "jwt-fresh" {
		t.Fatalf("http creds = %+v", creds)
	}
}

func TestAuthSessionAPICRUDAndManualRefresh(t *testing.T) {
	s, do := rewriteServer(t)
	pg := s.m.pg
	clean := func() { pg.Exec(`DELETE FROM traffic_auth_sessions WHERE name LIKE 't-authapi-%'`) }
	clean()
	t.Cleanup(clean)

	createBody := `{"name":"t-authapi-one","enabled":true,"host":"api.example.test","threshold":2,"window_seconds":30,"cooldown_seconds":30,"timeout_seconds":10,"refresh":{"kind":"script","interpreter":"/bin/sh","code":"cat >/dev/null; printf '{\"cookies\":{\"sid\":\"fresh\"}}'"}}`
	w := do(true, "POST", "/api/traffic/auth-sessions", createBody)
	if w.Code != 200 {
		t.Fatalf("create status = %d body=%s", w.Code, w.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created["enabled"] != false {
		t.Fatalf("created session must be disabled: %v", created["enabled"])
	}
	id := int64(created["id"].(float64))

	// The refresh script is sealed at rest.
	var raw string
	if err := pg.QueryRow(`SELECT refresh::text FROM traffic_auth_sessions WHERE id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, "__threatx_enc") {
		t.Fatalf("stored refresh is not sealed: %s", raw)
	}

	w = do(true, "POST", fmt.Sprintf("/api/traffic/auth-sessions/%d/toggle", id), `{"enabled":true}`)
	if w.Code != 200 {
		t.Fatalf("toggle status = %d body=%s", w.Code, w.Body.String())
	}

	w = do(true, "POST", fmt.Sprintf("/api/traffic/auth-sessions/%d/refresh", id), "")
	if w.Code != 200 {
		t.Fatalf("refresh status = %d body=%s", w.Code, w.Body.String())
	}
	var refreshed authSessionDTO
	if err := json.Unmarshal(w.Body.Bytes(), &refreshed); err != nil {
		t.Fatal(err)
	}
	if refreshed.State.Refreshes != 1 || len(refreshed.State.CookieNames) != 1 || refreshed.State.CookieNames[0] != "sid" {
		t.Fatalf("state after refresh = %+v", refreshed.State)
	}

	w = do(true, "GET", "/api/traffic/auth-sessions", "")
	if w.Code != 200 {
		t.Fatalf("list status = %d", w.Code)
	}
	var list struct {
		Sessions []authSessionDTO `json:"sessions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range list.Sessions {
		if s.ID == id {
			found = true
			var spec authRefreshSpec
			if err := json.Unmarshal(s.Refresh, &spec); err != nil {
				t.Fatalf("listed refresh: %v", err)
			}
			if spec.Kind != "script" || len(s.State.CookieNames) != 1 {
				t.Fatalf("listed session = %+v", s)
			}
		}
	}
	if !found {
		t.Fatal("created session not listed")
	}

	// Invalid host and missing refresh are refused.
	for _, body := range []string{
		`{"name":"t-authapi-bad","host":"http://bad.example","refresh":{"kind":"script","code":"x"}}`,
		`{"name":"t-authapi-bad","host":"api.example.test"}`,
	} {
		if w := do(true, "POST", "/api/traffic/auth-sessions", body); w.Code != 400 {
			t.Fatalf("invalid create status = %d body=%s", w.Code, w.Body.String())
		}
	}

	w = do(true, "DELETE", fmt.Sprintf("/api/traffic/auth-sessions/%d", id), "")
	if w.Code != 200 {
		t.Fatalf("delete status = %d body=%s", w.Code, w.Body.String())
	}
}
