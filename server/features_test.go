package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/evidence"
)

func newFeatureServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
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
	return s, m.pg
}

func callJSON(t *testing.T, h http.HandlerFunc, method, target, body string, path map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range path {
		r.SetPathValue(k, v)
	}
	r = r.WithContext(context.WithValue(r.Context(), identityKey{}, Identity{Username: authUsername, Role: db.RoleAdmin}))
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

func TestChainRunAPI(t *testing.T) {
	s, pg := newFeatureServer(t)
	task, err := pg.CreateTaskWithOptions("chain api task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	tid := itoa64(task.ID)
	w := callJSON(t, s.createChainRun, http.MethodPost, "/api/tasks/"+tid+"/chain-runs",
		`{"chain_id":"c1","name":"Chain","severity":"high","steps":[{"action":"step1"},{"action":"step2"}]}`,
		map[string]string{"id": tid})
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var created struct {
		ChainRun db.ChainRun `json:"chain_run"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	id := itoa64(created.ChainRun.ID)
	w = callJSON(t, s.startChainRun, http.MethodPost, "/api/chain-runs/"+id+"/start", `{}`, map[string]string{"id": id})
	if w.Code != 200 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	w = callJSON(t, s.advanceChainRun, http.MethodPost, "/api/chain-runs/"+id+"/advance",
		`{"step_index":0,"status":"verified","evidence":"proof","capability_gained":"Credential.Read"}`, map[string]string{"id": id})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"current_step":1`) {
		t.Fatalf("advance: %d %s", w.Code, w.Body)
	}
	w = callJSON(t, s.updateChainRunStatus, http.MethodPost, "/api/chain-runs/"+id+"/status", `{"action":"cancel"}`, map[string]string{"id": id})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"cancelled"`) {
		t.Fatalf("cancel: %d %s", w.Code, w.Body)
	}
}

func TestPortableExportImport(t *testing.T) {
	s, pg := newFeatureServer(t)
	task, err := pg.CreateTaskWithOptions("export task", "export goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "sqli", "SQLi", "high", "summary", "evidence", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Exec(`UPDATE findings SET report='# report' WHERE id=$1`, fid)
	w := callJSON(t, s.exportTask, http.MethodGet, "/api/tasks/"+itoa64(task.ID)+"/export", "", map[string]string{"id": itoa64(task.ID)})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"threatx-task/1"`) {
		t.Fatalf("export: %d %s", w.Code, w.Body)
	}
	var imported struct {
		TaskID           int64 `json:"task_id"`
		FindingsImported int   `json:"findings_imported"`
	}
	var exported map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &exported)
	raw, _ := json.Marshal(exported)
	w = callJSON(t, s.importTask, http.MethodPost, "/api/tasks/import", string(raw), nil)
	if w.Code != 201 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	_ = json.Unmarshal(w.Body.Bytes(), &imported)
	if imported.FindingsImported != 1 || imported.TaskID == 0 {
		t.Fatalf("import result: %+v", imported)
	}
	ntid := imported.TaskID
	t.Cleanup(func() { _ = pg.DeleteTask(ntid) })
	var report string
	if err := pg.QueryRow(`SELECT report FROM findings WHERE task_id=$1`, ntid).Scan(&report); err != nil || report != "# report" {
		t.Fatalf("imported report: %q (%v)", report, err)
	}
}

func TestSurfaceDiffAPI(t *testing.T) {
	s, pg := newFeatureServer(t)
	eng, err := pg.Engagements().CreateEngagement(db.EngagementInput{Name: "surface-diff-eng"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM engagements WHERE id=$1`, eng.ID) })
	engID := eng.ID
	mkTask := func(name string) *db.Task {
		task, err := pg.CreateTaskWithOptions(name, "goal", db.TaskCreateOptions{EngagementID: &engID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
		return task
	}
	t1, t2 := mkTask("scan 1"), mkTask("scan 2")
	if _, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://old.surface.test/", TaskID: t1.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://new.surface.test/", TaskID: t2.ID}); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.AddFinding(t1.ID, 0, "sqli", "Old SQLi", "high", "s", "e", "w", nil)
	_, _ = pg.AddFinding(t2.ID, 0, "xss", "New XSS", "medium", "s", "e", "w", nil)
	// Add same finding key to task 2 to verify fixed detection.
	if _, err := pg.AddFinding(t2.ID, 0, "sqli", "Old SQLi", "high", "s", "e", "w", nil); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Exec(`UPDATE findings SET status='fixed' WHERE task_id=$1 AND name='Old SQLi'`, t2.ID)
	w := callJSON(t, s.engagementSurfaceDiff, http.MethodGet, "/api/engagements/"+itoa64(eng.ID)+"/surface-diff", "", map[string]string{"id": itoa64(eng.ID)})
	if w.Code != 200 {
		t.Fatalf("surface diff: %d %s", w.Code, w.Body)
	}
	var diff surfaceDiff
	if err := json.Unmarshal(w.Body.Bytes(), &diff); err != nil {
		t.Fatal(err)
	}
	if len(diff.NewAssets) == 0 || len(diff.RemovedAssets) == 0 {
		t.Fatalf("asset diff: %+v", diff)
	}
	if len(diff.FixedFindings) != 1 || diff.FixedFindings[0].Name != "Old SQLi" {
		t.Fatalf("fixed findings: %+v", diff.FixedFindings)
	}
}

func TestSARIFAndVerifyBundleHandlers(t *testing.T) {
	s, pg := newFeatureServer(t)
	task, err := pg.CreateTaskWithOptions("sarif task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	if _, err := pg.AddFinding(task.ID, 0, "sqli", "SQLi", "high", "summary", "evidence", "w", nil); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/reports/sarif?task_id="+itoa64(task.ID), nil)
	w := httptest.NewRecorder()
	s.sarifExport(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"version":"2.1.0"`) || !strings.Contains(w.Body.String(), `"ruleId":"sqli"`) {
		t.Fatalf("sarif: %d %s", w.Code, w.Body)
	}
	// Signed bundle verify endpoint: valid bundle then tampered bundle.
	key := evidenceBundleSigningKey()
	res, err := evidence.Build(evidence.BundleInput{FindingID: 1, Name: "SQLi", Severity: "high", Summary: "s", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	vw := httptest.NewRecorder()
	s.verifyEvidenceBundle(vw, httptest.NewRequest(http.MethodPost, "/api/evidence/verify-bundle", bytes.NewReader(res.Zip)))
	if vw.Code != 200 || !strings.Contains(vw.Body.String(), `"valid":true`) {
		t.Fatalf("verify valid: %d %s", vw.Code, vw.Body)
	}
	bad := append([]byte(nil), res.Zip...)
	bad[len(bad)/2] ^= 0xff
	vw = httptest.NewRecorder()
	s.verifyEvidenceBundle(vw, httptest.NewRequest(http.MethodPost, "/api/evidence/verify-bundle", bytes.NewReader(bad)))
	if vw.Code != 200 || !strings.Contains(vw.Body.String(), `"valid":false`) {
		t.Fatalf("verify tampered: %d %s", vw.Code, vw.Body)
	}
}

func TestIntegrationPushAndSyncHandlers(t *testing.T) {
	s, pg := newFeatureServer(t)
	var methods []string
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPost {
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 9, "html_url": "https://github.test/o/r/issues/9", "state": "open"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"state": "closed"})
	}))
	defer gh.Close()
	task, err := pg.CreateTaskWithOptions("integ task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "xss", "XSS", "medium", "summary", "evidence", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	integ, err := pg.SaveIssueIntegration("gh-test", "github", json.RawMessage(`{"token":"t","repo":"o/r","api_base":"`+gh.URL+`"}`), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteIssueIntegration(integ.ID) })
	_, _ = pg.Exec(`DELETE FROM finding_external_links WHERE finding_id=$1`, fid)
	fids, iids := itoa64(fid), itoa64(integ.ID)
	w := callJSON(t, s.pushFindingIntegration, http.MethodPost, "/api/findings/"+fids+"/push/"+iids, "", map[string]string{"id": fids, "integration": iids})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"external_id":"9"`) {
		t.Fatalf("push: %d %s", w.Code, w.Body)
	}
	_, _ = pg.Exec(`UPDATE findings SET status='fixed' WHERE id=$1`, fid)
	w = callJSON(t, s.syncFindingIntegrations, http.MethodPost, "/api/findings/"+fids+"/sync", "", map[string]string{"id": fids})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"synced":1`) {
		t.Fatalf("sync: %d %s", w.Code, w.Body)
	}
	if len(methods) != 2 || methods[1] != "PATCH /repos/o/r/issues/9" {
		t.Fatalf("github requests: %v", methods)
	}
}

func TestEvalLabAutoRollback(t *testing.T) {
	s, pg := newFeatureServer(t)
	_, _ = pg.Exec(`DELETE FROM agents WHERE key='eval_test_agent'`)
	if _, err := pg.Exec(`INSERT INTO agents(key,name,description,role,builtin,enabled) VALUES('eval_test_agent','eval','eval','assistant',false,true)`); err != nil {
		t.Fatal(err)
	}
	ag, err := pg.GetAgentByKey("eval_test_agent")
	if err != nil || ag == nil {
		t.Fatalf("agent: %v %v", ag, err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM agents WHERE id=$1`, ag.ID) })
	if _, err := pg.Exec(`INSERT INTO agent_prompts(agent_id,version,template_text) VALUES($1,1,'v1'),($1,2,'v2')`, ag.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE agents SET current_prompt_id=(SELECT id FROM agent_prompts WHERE agent_id=$1 AND version=2) WHERE id=$1`, ag.ID); err != nil {
		t.Fatal(err)
	}
	suite := "eval-rollback-suite-" + itoa64(time.Now().UnixNano())
	defer pg.Exec(`DELETE FROM eval_runs WHERE suite=$1`, suite)
	baseBody := `{"suite":"` + suite + `","agent_key":"eval_test_agent","prompt_version":"1","model":"m1","samples":[{"case":"a","expected":true,"detected":true,"verified":true}]}`
	w := callJSON(t, s.createEvalRun, http.MethodPost, "/api/eval/runs", baseBody, nil)
	if w.Code != 200 {
		t.Fatalf("baseline eval: %d %s", w.Code, w.Body)
	}
	candBody := `{"suite":"` + suite + `","agent_key":"eval_test_agent","prompt_version":"2","model":"m1","auto_rollback":true,"samples":[{"case":"a","expected":true,"detected":false},{"case":"b","expected":false,"detected":true}]}`
	w = callJSON(t, s.createEvalRun, http.MethodPost, "/api/eval/runs", candBody, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"verdict":"regressed"`) || !strings.Contains(w.Body.String(), `"rolled_back":true`) {
		t.Fatalf("candidate eval: %d %s", w.Code, w.Body)
	}
	var cur int
	if err := pg.QueryRow(`SELECT ap.version FROM agents a JOIN agent_prompts ap ON ap.id=a.current_prompt_id WHERE a.id=$1`, ag.ID).Scan(&cur); err != nil || cur != 1 {
		t.Fatalf("prompt version after rollback = %d (%v)", cur, err)
	}
}

func TestOIDCLoginCallback(t *testing.T) {
	s, pg := newFeatureServer(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var idpURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": idpURL, "authorization_endpoint": idpURL + "/authorize",
			"token_endpoint": idpURL + "/token", "jwks_uri": idpURL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("code") != "good-code" {
			w.WriteHeader(400)
			return
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": idpURL, "aud": "client1", "sub": "sso-subject-1",
			"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "sso.user",
			"email": "sso@example.test", "groups": []string{"admins"},
		})
		tok.Header["kid"] = "k1"
		signed, _ := tok.SignedString(key)
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": signed})
	})
	idp := httptest.NewServer(mux)
	defer idp.Close()
	idpURL = idp.URL
	_, _ = pg.Exec(`DELETE FROM users WHERE oidc_subject='sso-subject-1'`)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE oidc_subject='sso-subject-1'`) })
	t.Setenv("THREATX_OIDC_ISSUER", idp.URL)
	t.Setenv("THREATX_OIDC_CLIENT_ID", "client1")
	t.Setenv("THREATX_OIDC_CLIENT_SECRET", "secret")
	t.Setenv("THREATX_OIDC_REDIRECT_URL", "http://threatx.test/api/auth/oidc/callback")
	t.Setenv("THREATX_OIDC_ADMIN_GROUP", "admins")
	t.Setenv("THREATX_OIDC_DEFAULT_ROLE", "readonly")

	lw := httptest.NewRecorder()
	s.oidcLogin(lw, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login", nil))
	if lw.Code != 302 {
		t.Fatalf("oidc login: %d %s", lw.Code, lw.Body)
	}
	loc, err := url.Parse(lw.Header().Get("Location"))
	if err != nil || loc.Query().Get("state") == "" || loc.Query().Get("client_id") != "client1" {
		t.Fatalf("authorize redirect: %v", lw.Header().Get("Location"))
	}
	cw := httptest.NewRecorder()
	s.oidcCallback(cw, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code=good-code&state="+url.QueryEscape(loc.Query().Get("state")), nil))
	if cw.Code != 200 {
		t.Fatalf("oidc callback: %d %s", cw.Code, cw.Body)
	}
	m := regexp.MustCompile(`setItem\("threatx_token","([^"]+)"\)`).FindStringSubmatch(cw.Body.String())
	if len(m) != 2 {
		t.Fatalf("no token in callback page: %s", cw.Body.String())
	}
	u, err := pg.UserByOIDCSubject("sso-subject-1")
	if err != nil || u == nil || u.Role != db.RoleAdmin {
		t.Fatalf("oidc provisioned user: %+v %v", u, err)
	}
	inner := http.NewServeMux()
	inner.HandleFunc("GET /api/who", func(w http.ResponseWriter, r *http.Request) {
		id, _ := identityFrom(r.Context())
		writeJSON(w, 200, map[string]any{"user": id.Username, "role": id.Role})
	})
	h := s.requireAuth(inner)
	req := httptest.NewRequest(http.MethodGet, "/api/who", nil)
	req.Header.Set("Authorization", "Bearer "+m[1])
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != 200 || !strings.Contains(rw.Body.String(), `"role":"admin"`) {
		t.Fatalf("sso session request: %d %s", rw.Code, rw.Body)
	}
}

func TestEngagementScopedAccess(t *testing.T) {
	s, pg := newFeatureServer(t)
	eng1, err := pg.Engagements().CreateEngagement(db.EngagementInput{Name: "scope-eng-1"})
	if err != nil {
		t.Fatal(err)
	}
	eng2, err := pg.Engagements().CreateEngagement(db.EngagementInput{Name: "scope-eng-2"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM engagements WHERE id IN ($1,$2)`, eng1.ID, eng2.ID) })
	e1, e2 := eng1.ID, eng2.ID
	t1, err := pg.CreateTaskWithOptions("scoped task 1", "goal", db.TaskCreateOptions{EngagementID: &e1})
	if err != nil {
		t.Fatal(err)
	}
	t2, err := pg.CreateTaskWithOptions("scoped task 2", "goal", db.TaskCreateOptions{EngagementID: &e2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(t1.ID); _ = pg.DeleteTask(t2.ID) })
	_, _ = pg.Exec(`DELETE FROM users WHERE username='scoped-user'`)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct-horse-battery"), bcrypt.DefaultCost)
	u, err := pg.CreateUser("scoped-user", string(hash), db.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteUser(u.ID) })
	if err := pg.SetUserEngagementScope(u.ID, true, []int64{e1}); err != nil {
		t.Fatal(err)
	}
	tok, err := signUserJWT(s.jwtKey, *u)
	if err != nil {
		t.Fatal(err)
	}
	inner := http.NewServeMux()
	inner.HandleFunc("GET /api/tasks/{id}", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]any{"ok": true}) })
	h := s.requireAuth(inner)
	do := func(path string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		return rw.Code
	}
	if code := do("/api/tasks/" + itoa64(t1.ID)); code != 200 {
		t.Fatalf("allowed task: %d", code)
	}
	if code := do("/api/tasks/" + itoa64(t2.ID)); code != 403 {
		t.Fatalf("forbidden task: %d, want 403", code)
	}
	if code := do("/api/engagements/" + itoa64(eng2.ID)); code != 403 {
		t.Fatalf("forbidden engagement: %d, want 403", code)
	}
}
