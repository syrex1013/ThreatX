package server

import (
	"log/slog"

	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/traffic"
	"github.com/syrex1013/ThreatX/traffic/rewrite"
)

// --- Auto-refreshing auth & session manager ---
//
// Operator-defined sessions watch the capture proxy for 401/403 spikes on a
// host. When a spike crosses the threshold the server runs the session's
// Playwright or HTTP refresh script, parses the fresh cookies/headers from its
// JSON output, and hot-swaps them into subsequent proxied and probe requests
// (traffic.AuthSessionSet). The API is administrator-only, like rewrite rules
// and tampering hooks; it is never exposed as an agent tool.

const (
	maxAuthScriptBytes = 64 << 10
	maxAuthBodyBytes   = 64 << 10
	maxAuthHeaderBytes = 8 << 10
	maxAuthExtract     = 20
	maxAuthHeaders     = 50
)

var errAuthSessionInvalid = errors.New("invalid auth session")

func authSessionInvalid(err error) error {
	return fmt.Errorf("%w: %v", errAuthSessionInvalid, err)
}

// authRefreshSpec is the operator-defined refresh action. kind=script runs
// code with python3/python/node (Playwright or any HTTP client) and reads a
// JSON result on stdout; kind=http performs one HTTP request and reads
// Set-Cookie plus optional JSON body paths.
type authRefreshSpec struct {
	Kind        string            `json:"kind"` // http | script
	Method      string            `json:"method,omitempty"`
	URL         string            `json:"url,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body,omitempty"`
	Extract     map[string]string `json:"extract,omitempty"` // header name -> JSON body dot path
	Interpreter string            `json:"interpreter,omitempty"`
	Code        string            `json:"code,omitempty"`
}

func decodeAuthRefreshSpec(raw json.RawMessage) (authRefreshSpec, error) {
	var spec authRefreshSpec
	if len(raw) == 0 {
		return spec, errors.New("refresh is required")
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		return spec, fmt.Errorf("refresh: %w", err)
	}
	return spec, nil
}

func validAuthInterpreter(s string) bool {
	switch s {
	case "python3", "python", "node":
		return true
	}
	return filepath.IsAbs(s) && !strings.ContainsAny(s, " \t\r\n\x00")
}

func validateAuthRefreshSpec(spec authRefreshSpec) error {
	switch spec.Kind {
	case "http":
		u, err := url.Parse(strings.TrimSpace(spec.URL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("refresh.url must be an http(s) URL")
		}
		if m := strings.ToUpper(strings.TrimSpace(spec.Method)); m != "" && !rewrite.ValidToken(m) {
			return errors.New("refresh.method is not a valid HTTP method")
		}
		if len(spec.Body) > maxAuthBodyBytes {
			return errors.New("refresh.body is too large")
		}
		if len(spec.Headers) > maxAuthHeaders {
			return errors.New("refresh.headers has too many entries")
		}
		for name, value := range spec.Headers {
			canon, err := rewrite.ValidateHeaderTarget(name)
			if err != nil {
				return fmt.Errorf("refresh.headers %q: %w", name, err)
			}
			if len(value) > maxAuthHeaderBytes {
				return fmt.Errorf("refresh.headers %q: value is too large", canon)
			}
			if err := rewrite.ValidateHeaderValue(value); err != nil {
				return fmt.Errorf("refresh.headers %q: %w", canon, err)
			}
		}
		if len(spec.Extract) > maxAuthExtract {
			return errors.New("refresh.extract has too many entries")
		}
		for header, path := range spec.Extract {
			if _, err := rewrite.ValidateHeaderTarget(header); err != nil {
				return fmt.Errorf("refresh.extract %q: %w", header, err)
			}
			if strings.TrimSpace(path) == "" {
				return errors.New("refresh.extract path cannot be empty")
			}
		}
		if spec.Code != "" || spec.Interpreter != "" {
			return errors.New("refresh.code/interpreter are only valid for kind=script")
		}
	case "script":
		if strings.TrimSpace(spec.Code) == "" {
			return errors.New("refresh.code is required for kind=script")
		}
		if len(spec.Code) > maxAuthScriptBytes {
			return errors.New("refresh.code is too large")
		}
		interp := strings.TrimSpace(spec.Interpreter)
		if interp == "" {
			interp = "python3"
		}
		if !validAuthInterpreter(interp) {
			return errors.New("refresh.interpreter must be python3, python, node or an absolute path")
		}
		if spec.URL != "" || spec.Method != "" || len(spec.Headers) > 0 || spec.Body != "" || len(spec.Extract) > 0 {
			return errors.New("http refresh fields are only valid for kind=http")
		}
	default:
		return errors.New("refresh.kind must be http or script")
	}
	return nil
}

func authRuleFromRow(row db.AuthSession) traffic.AuthSessionRule {
	return traffic.AuthSessionRule{
		ID: row.ID, Name: row.Name, Enabled: row.Enabled, Host: row.Host,
		Statuses: row.Statuses, WindowSeconds: row.WindowSeconds, Threshold: row.Threshold,
		CooldownSeconds: row.CooldownSeconds, TimeoutSeconds: row.TimeoutSeconds,
		Refresh: row.Refresh, Note: row.Note,
	}
}

// AuthSessions returns the process-wide auth session set (never nil on a
// Manager created by NewManager).
func (m *Manager) AuthSessions() *traffic.AuthSessionSet {
	if m == nil {
		return nil
	}
	return m.authSessions
}

// SessionVault returns the process-wide RAM-only role session vault.
func (m *Manager) SessionVault() *traffic.SessionVault {
	if m == nil {
		return nil
	}
	return m.sessionVault
}

// SetAuthRefresh installs the server's refresh runner and reloads the compiled
// sessions so the callback is live on every rule.
func (m *Manager) SetAuthRefresh(fn traffic.AuthRefreshFunc) {
	if m == nil {
		return
	}
	m.authSessionMu.Lock()
	m.authRefresh = fn
	m.authSessionMu.Unlock()
	m.reloadAuthSessions()
}

// reloadAuthSessions re-reads traffic_auth_sessions and updates the shared set
// in place (existing session IDs keep their runtime state).
func (m *Manager) reloadAuthSessions() {
	if m == nil || m.pg == nil || m.authSessions == nil {
		return
	}
	m.authSessionMu.Lock()
	refresh := m.authRefresh
	m.authSessionMu.Unlock()
	rows, err := m.pg.ListAuthSessions()
	if err != nil {
		slog.Info(fmt.Sprintf("[auth-session] sessions not reloaded: %v", err))
		return
	}
	rules := make([]traffic.AuthSessionRule, 0, len(rows))
	for _, row := range rows {
		rules = append(rules, authRuleFromRow(row))
	}
	m.authSessions.Update(rules, refresh)
}

// wireAuthSessions connects the session set to the traffic proxy, the agent
// probe clients and the server refresh runner.
func (s *Server) wireAuthSessions() {
	if s == nil || s.m == nil {
		return
	}
	if s.m.authSessions != nil {
		agent.SetSessionAuthHook(s.m.authSessions.ApplyRequest)
	}
	if s.m.pg != nil {
		s.m.SetAuthRefresh(s.runAuthRefresh)
	}
	if s.m.traffic != nil {
		s.m.traffic.SetAuthSessions(s.m.authSessions)
		s.m.traffic.SetSessionVault(s.m.sessionVault)
	}
}

// runAuthRefresh executes one session refresh (Playwright/HTTP script or HTTP
// request) and returns the normalized fresh credentials.
func (s *Server) runAuthRefresh(ctx context.Context, rule traffic.AuthSessionRule, current traffic.AuthCreds) (traffic.AuthCreds, error) {
	spec, err := decodeAuthRefreshSpec(rule.Refresh)
	if err != nil {
		return traffic.AuthCreds{}, err
	}
	if err := validateAuthRefreshSpec(spec); err != nil {
		return traffic.AuthCreds{}, err
	}
	timeout := time.Duration(rule.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	switch spec.Kind {
	case "http":
		return s.runHTTPAuthRefresh(rctx, rule, spec, current)
	case "script":
		return s.runScriptAuthRefresh(rctx, rule, spec, current)
	}
	return traffic.AuthCreds{}, fmt.Errorf("unknown refresh kind %q", spec.Kind)
}

func (s *Server) runHTTPAuthRefresh(ctx context.Context, rule traffic.AuthSessionRule, spec authRefreshSpec, current traffic.AuthCreds) (traffic.AuthCreds, error) {
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, spec.URL, strings.NewReader(spec.Body))
	if err != nil {
		return traffic.AuthCreds{}, err
	}
	for k, v := range spec.Headers {
		req.Header.Set(k, v)
	}
	// Carry the current session so a refresh-token endpoint can read it, unless
	// the spec overrides the header explicitly.
	_, cookieOverridden := spec.Headers["Cookie"]
	if !cookieOverridden && len(current.Cookies) > 0 && req.Header.Get("Cookie") == "" {
		names := make([]string, 0, len(current.Cookies))
		for n := range current.Cookies {
			names = append(names, n)
		}
		sort.Strings(names)
		parts := make([]string, 0, len(names))
		for _, n := range names {
			parts = append(parts, n+"="+current.Cookies[n])
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	for name, value := range current.Headers {
		if _, overridden := spec.Headers[name]; overridden {
			continue
		}
		if req.Header.Get(name) == "" {
			req.Header.Set(name, value)
		}
	}
	client := &http.Client{}
	if gp := s.m.GlobalProxy(); gp != "" {
		if pu, perr := url.Parse(gp); perr == nil {
			client.Transport = &http.Transport{Proxy: http.ProxyURL(pu)}
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return traffic.AuthCreds{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return traffic.AuthCreds{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return traffic.AuthCreds{}, fmt.Errorf("refresh HTTP %d", resp.StatusCode)
	}
	creds := traffic.AuthCreds{}
	for _, c := range resp.Cookies() {
		if c.Name == "" {
			continue
		}
		if creds.Cookies == nil {
			creds.Cookies = map[string]string{}
		}
		creds.Cookies[c.Name] = c.Value
	}
	if len(spec.Extract) > 0 {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var doc any
		if err := dec.Decode(&doc); err != nil {
			return traffic.AuthCreds{}, fmt.Errorf("refresh body is not JSON: %w", err)
		}
		for header, path := range spec.Extract {
			v, ok := jsonPathString(doc, path)
			if !ok {
				return traffic.AuthCreds{}, fmt.Errorf("refresh extract %s: path %q not found", header, path)
			}
			if creds.Headers == nil {
				creds.Headers = map[string]string{}
			}
			creds.Headers[header] = v
		}
	} else if len(body) > 0 {
		// A JSON body in the script output shape may also carry fresh material.
		if parsed, perr := parseAuthRefreshOutput(body); perr == nil {
			if len(parsed.Cookies) > 0 {
				if creds.Cookies == nil {
					creds.Cookies = map[string]string{}
				}
				for k, v := range parsed.Cookies {
					creds.Cookies[k] = v
				}
			}
			for k, v := range parsed.Headers {
				if creds.Headers == nil {
					creds.Headers = map[string]string{}
				}
				creds.Headers[k] = v
			}
		}
	}
	return traffic.NormalizeAuthCreds(creds)
}

func (s *Server) runScriptAuthRefresh(ctx context.Context, rule traffic.AuthSessionRule, spec authRefreshSpec, current traffic.AuthCreds) (traffic.AuthCreds, error) {
	interp := strings.TrimSpace(spec.Interpreter)
	if interp == "" {
		interp = "python3"
	}
	exe, err := exec.LookPath(interp)
	if err != nil {
		return traffic.AuthCreds{}, fmt.Errorf("refresh interpreter %q not found: %w", interp, err)
	}
	ext := ".py"
	if filepath.Base(exe) == "node" || filepath.Base(interp) == "node" {
		ext = ".js"
	}
	dir := s.m.dir
	if s.execPriv.Enabled && s.execPriv.ScriptDir != "" {
		dir = s.execPriv.ScriptDir
	}
	f, err := os.CreateTemp(dir, "auth-refresh-*"+ext)
	if err != nil {
		return traffic.AuthCreds{}, fmt.Errorf("refresh script file: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(spec.Code); err != nil {
		f.Close()
		return traffic.AuthCreds{}, err
	}
	if err := f.Close(); err != nil {
		return traffic.AuthCreds{}, err
	}
	if err := prepareExecScript(s.execPriv, tmp); err != nil {
		return traffic.AuthCreds{}, err
	}
	state, _ := json.Marshal(map[string]any{
		"host": rule.Host, "name": rule.Name,
		"headers": current.Headers, "cookies": current.Cookies,
	})
	cmd := exec.CommandContext(ctx, exe, tmp)
	cmd.Dir = dir
	env := agentProcessEnv(s.execPriv)
	if gp := s.m.GlobalProxy(); gp != "" {
		env = append(env, "HTTP_PROXY="+gp, "HTTPS_PROXY="+gp, "http_proxy="+gp, "https_proxy="+gp, "ALL_PROXY="+gp, "all_proxy="+gp)
	}
	env = append(env, "THREATX_AUTH_HOST="+rule.Host, "THREATX_AUTH_SESSION="+rule.Name)
	if ext == ".js" {
		if np := nodeModulePath(); np != "" {
			env = append(env, "NODE_PATH="+np)
		}
	}
	cmd.Env = env
	applyExecCredential(cmd, s.execPriv)
	var out, errb limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	cmd.Stdin = bytes.NewReader(state)
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg != "" {
			return traffic.AuthCreds{}, fmt.Errorf("refresh script failed: %v: %s", err, truncateRunes(msg, 300))
		}
		return traffic.AuthCreds{}, fmt.Errorf("refresh script failed: %w", err)
	}
	return parseAuthRefreshOutput(out.Bytes())
}

var (
	nodePathOnce sync.Once
	nodePathVal  string
)

// nodeModulePath resolves the global node_modules directory so a Playwright
// script can require("playwright") when run from a temp file.
func nodeModulePath() string {
	nodePathOnce.Do(func() {
		if out, err := exec.Command("npm", "root", "-g").Output(); err == nil {
			nodePathVal = strings.TrimSpace(string(out))
		}
	})
	cur := strings.TrimSpace(os.Getenv("NODE_PATH"))
	switch {
	case cur != "" && nodePathVal != "":
		return cur + string(os.PathListSeparator) + nodePathVal
	case cur != "":
		return cur
	default:
		return nodePathVal
	}
}

// limitedBuffer keeps at most max bytes (default 1 MiB) of child output while
// always reporting a full write so the child does not fail with short write.
type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.max <= 0 {
		b.max = 1 << 20
	}
	if rem := b.max - b.buf.Len(); rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = b.buf.Write(p)
	}
	return n, nil
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }

// parseAuthRefreshOutput reads the JSON result a refresh script prints: the
// whole stdout, or the last line holding a JSON object when the script logs
// lines first. Accepted shape:
//
//	{"headers":{"Cookie":"a=1","X-CSRF-Token":"..."},"cookies":{"sid":"..."}}
//
// cookies may also be a raw cookie string or a Playwright array of
// {name,value} objects; "cookie" is a raw cookie string alias.
func parseAuthRefreshOutput(raw []byte) (traffic.AuthCreds, error) {
	text := string(raw)
	candidates := []string{strings.TrimSpace(text)}
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
			candidates = append(candidates, line)
			break
		}
	}
	var lastErr error
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		var obj struct {
			Headers map[string]string `json:"headers"`
			Cookies json.RawMessage   `json:"cookies"`
			Cookie  string            `json:"cookie"`
		}
		if err := json.Unmarshal([]byte(cand), &obj); err != nil {
			lastErr = err
			continue
		}
		creds := traffic.AuthCreds{Headers: obj.Headers}
		if len(obj.Cookies) > 0 && string(obj.Cookies) != "null" {
			cookies, err := decodeRefreshCookies(obj.Cookies)
			if err != nil {
				lastErr = err
				continue
			}
			creds.Cookies = cookies
		}
		if strings.TrimSpace(obj.Cookie) != "" {
			if creds.Headers == nil {
				creds.Headers = map[string]string{}
			}
			creds.Headers["Cookie"] = obj.Cookie
		}
		norm, err := traffic.NormalizeAuthCreds(creds)
		if err != nil {
			lastErr = err
			continue
		}
		return norm, nil
	}
	if lastErr == nil {
		lastErr = errors.New("refresh script printed no JSON result")
	}
	return traffic.AuthCreds{}, lastErr
}

func decodeRefreshCookies(raw json.RawMessage) (map[string]string, error) {
	var m map[string]string
	if json.Unmarshal(raw, &m) == nil {
		return m, nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		out := map[string]string{}
		for _, part := range strings.Split(s, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, value, ok := strings.Cut(part, "=")
			if !ok || strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("invalid cookie %q", part)
			}
			out[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
		return out, nil
	}
	var arr []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	if json.Unmarshal(raw, &arr) == nil {
		out := map[string]string{}
		for _, c := range arr {
			if strings.TrimSpace(c.Name) != "" {
				out[strings.TrimSpace(c.Name)] = c.Value
			}
		}
		return out, nil
	}
	return nil, errors.New("refresh.cookies must be an object, a cookie string or an array of {name,value}")
}

// jsonPathString resolves a dotted path (a.b[0].c) in a decoded JSON document
// to a scalar string.
func jsonPathString(doc any, path string) (string, bool) {
	cur := doc
	for _, seg := range strings.Split(strings.TrimSpace(path), ".") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return "", false
		}
		if i := strings.IndexByte(seg, '['); i >= 0 {
			if !strings.HasSuffix(seg, "]") {
				return "", false
			}
			name := seg[:i]
			idx, err := strconv.Atoi(seg[i+1 : len(seg)-1])
			if err != nil {
				return "", false
			}
			if name != "" {
				m, ok := cur.(map[string]any)
				if !ok {
					return "", false
				}
				cur, ok = m[name]
				if !ok {
					return "", false
				}
			}
			arr, ok := cur.([]any)
			if !ok || idx < 0 || idx >= len(arr) {
				return "", false
			}
			cur = arr[idx]
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = m[seg]
		if !ok {
			return "", false
		}
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(v), true
	}
	return "", false
}

// --- HTTP API ---

type authSessionReq struct {
	Name            string           `json:"name"`
	Enabled         bool             `json:"enabled"`
	Host            string           `json:"host"`
	Statuses        []int            `json:"statuses,omitempty"`
	WindowSeconds   int              `json:"window_seconds,omitempty"`
	Threshold       int              `json:"threshold,omitempty"`
	CooldownSeconds int              `json:"cooldown_seconds,omitempty"`
	TimeoutSeconds  int              `json:"timeout_seconds,omitempty"`
	Refresh         *authRefreshSpec `json:"refresh,omitempty"`
	Note            string           `json:"note,omitempty"`
}

type authSessionDTO struct {
	ID              int64                    `json:"id"`
	Name            string                   `json:"name"`
	Enabled         bool                     `json:"enabled"`
	Host            string                   `json:"host"`
	Statuses        []int                    `json:"statuses"`
	WindowSeconds   int                      `json:"window_seconds"`
	Threshold       int                      `json:"threshold"`
	CooldownSeconds int                      `json:"cooldown_seconds"`
	TimeoutSeconds  int                      `json:"timeout_seconds"`
	Refresh         json.RawMessage          `json:"refresh"`
	Note            string                   `json:"note"`
	CreatedAt       time.Time                `json:"created_at"`
	UpdatedAt       time.Time                `json:"updated_at"`
	State           traffic.AuthSessionState `json:"state"`
}

func (m *Manager) authSessionDTO(row db.AuthSession) authSessionDTO {
	out := authSessionDTO{
		ID: row.ID, Name: row.Name, Enabled: row.Enabled, Host: row.Host, Statuses: row.Statuses,
		WindowSeconds: row.WindowSeconds, Threshold: row.Threshold, CooldownSeconds: row.CooldownSeconds,
		TimeoutSeconds: row.TimeoutSeconds, Refresh: row.Refresh, Note: row.Note,
		CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
	}
	if len(out.Statuses) == 0 {
		out.Statuses = []int{401, 403}
	}
	if m.authSessions != nil {
		if st, ok := m.authSessions.State(row.ID); ok {
			out.State = st
		}
	}
	return out
}

func authSessionWriteErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, 404, "auth session not found")
	case errors.Is(err, errAuthSessionInvalid), errors.Is(err, db.ErrAuthSessionLimit), errors.Is(err, db.ErrAuthSessionEnabledLimit):
		writeErr(w, 400, err.Error())
	default:
		writeErr(w, 500, err.Error())
	}
}

// authSessionRowFromReq validates req and returns the stored row fields plus
// the compiled rule. stored is nil on create; it supplies the refresh spec a
// PUT left out.
func authSessionRowFromReq(req authSessionReq, stored *db.AuthSession) (db.AuthSession, traffic.AuthSessionRule, error) {
	row := db.AuthSession{
		Name: req.Name, Enabled: req.Enabled, Host: req.Host, Statuses: req.Statuses,
		WindowSeconds: req.WindowSeconds, Threshold: req.Threshold, CooldownSeconds: req.CooldownSeconds,
		TimeoutSeconds: req.TimeoutSeconds, Note: req.Note,
	}
	if req.Refresh != nil {
		raw, err := json.Marshal(req.Refresh)
		if err != nil {
			return row, traffic.AuthSessionRule{}, authSessionInvalid(err)
		}
		row.Refresh = raw
	} else if stored != nil {
		row.Refresh = stored.Refresh
	} else {
		return row, traffic.AuthSessionRule{}, authSessionInvalid(errors.New("refresh is required"))
	}
	rule := traffic.NormalizeAuthSessionRule(authRuleFromRow(row))
	if err := traffic.ValidateAuthSessionRule(rule); err != nil {
		return row, rule, authSessionInvalid(err)
	}
	spec, err := decodeAuthRefreshSpec(row.Refresh)
	if err != nil {
		return row, rule, authSessionInvalid(err)
	}
	if err := validateAuthRefreshSpec(spec); err != nil {
		return row, rule, authSessionInvalid(err)
	}
	row.Name, row.Host, row.Statuses = rule.Name, rule.Host, rule.Statuses
	row.WindowSeconds, row.Threshold = rule.WindowSeconds, rule.Threshold
	row.CooldownSeconds, row.TimeoutSeconds = rule.CooldownSeconds, rule.TimeoutSeconds
	return row, rule, nil
}

func (s *Server) authSessionList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, err := pg.ListAuthSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]authSessionDTO, 0, len(rows))
	for _, row := range rows {
		out = append(out, s.m.authSessionDTO(row))
	}
	writeJSON(w, 200, map[string]any{"sessions": out})
}

func (s *Server) authSessionCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req authSessionReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	row, _, err := authSessionRowFromReq(req, nil)
	if err != nil {
		authSessionWriteErr(w, err)
		return
	}
	row.Enabled = false // a session is always created disabled
	created, err := pg.CreateAuthSession(row)
	if err != nil {
		authSessionWriteErr(w, err)
		return
	}
	s.m.reloadAuthSessions()
	writeJSON(w, 200, s.m.authSessionDTO(created))
}

func (s *Server) authSessionUpdate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad auth session id")
		return
	}
	var req authSessionReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	row, err := pg.UpdateAuthSession(id, func(stored db.AuthSession) (db.AuthSession, error) {
		next, _, err := authSessionRowFromReq(req, &stored)
		return next, err
	})
	if err != nil {
		authSessionWriteErr(w, err)
		return
	}
	s.m.reloadAuthSessions()
	writeJSON(w, 200, s.m.authSessionDTO(row))
}

func (s *Server) authSessionDelete(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad auth session id")
		return
	}
	if err := pg.DeleteAuthSession(id); err != nil {
		authSessionWriteErr(w, err)
		return
	}
	s.m.reloadAuthSessions()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) authSessionToggle(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad auth session id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Enabled {
		// Re-validate a stored session before enabling it, like rewrite rules.
		stored, err := pg.GetAuthSession(id)
		if err != nil {
			authSessionWriteErr(w, err)
			return
		}
		if _, _, err := authSessionRowFromReq(authSessionReq{
			Name: stored.Name, Enabled: true, Host: stored.Host, Statuses: stored.Statuses,
			WindowSeconds: stored.WindowSeconds, Threshold: stored.Threshold,
			CooldownSeconds: stored.CooldownSeconds, TimeoutSeconds: stored.TimeoutSeconds,
			Note: stored.Note,
		}, &stored); err != nil {
			authSessionWriteErr(w, err)
			return
		}
	}
	if err := pg.ToggleAuthSession(id, req.Enabled); err != nil {
		authSessionWriteErr(w, err)
		return
	}
	s.m.reloadAuthSessions()
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (s *Server) authSessionRefresh(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad auth session id")
		return
	}
	state, err := s.m.AuthSessions().RefreshNow(r.Context(), id)
	switch {
	case errors.Is(err, traffic.ErrAuthSessionNotFound):
		writeErr(w, 404, "auth session not found")
		return
	case errors.Is(err, traffic.ErrAuthSessionInFlight):
		writeErr(w, 409, err.Error())
		return
	case errors.Is(err, traffic.ErrAuthRefreshUnconfigured):
		writeErr(w, 503, err.Error())
		return
	case err != nil:
		writeErr(w, 502, err.Error())
		return
	}
	row, gerr := pg.GetAuthSession(id)
	if gerr != nil {
		authSessionWriteErr(w, gerr)
		return
	}
	dto := s.m.authSessionDTO(row)
	dto.State = state
	writeJSON(w, 200, dto)
}
