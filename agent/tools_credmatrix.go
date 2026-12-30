package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/guard"
	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/probe"
	"github.com/syrex1013/ThreatX/sandbox"
)

// Credential-reuse matrix: tries the task's recorded test accounts against
// discovered intranet services and login portals. Every request goes through
// the same target-gated / task-scoped HTTP client as the probe tools, every
// attempt passes the WAF-ban and login-lockout cooldown guard, attempts are
// bounded, identical (credential, service) pairs run once, and the result
// records positive and negative evidence with redacted credential identifiers.
// Passwords stay in the task credential store and never appear in the result.

const (
	credMatrixToolName       = "credential_matrix"
	credMatrixDefaultTries   = 24
	credMatrixMaxTries       = 100
	credMatrixMaxTargets     = 20
	credMatrixMaxBodyBytes   = 64 << 10
	credMatrixDefaultTimeout = 8 * time.Second
	credMatrixMaxTimeout     = 60 * time.Second
)

// CredMatrixTarget is one discovered service or login portal candidate.
type CredMatrixTarget struct {
	Service       string `json:"service,omitempty"`
	URL           string `json:"url"`
	Domain        string `json:"domain,omitempty"`         // credential domain to match; empty = any
	Kind          string `json:"kind,omitempty"`           // auto | form | basic
	UsernameField string `json:"username_field,omitempty"` // form field override
	PasswordField string `json:"password_field,omitempty"` // form field override
}

// CredMatrixEvidence is one recorded attempt or skip. Credential is a masked
// identifier such as "a***@app.example"; it never carries a password.
type CredMatrixEvidence struct {
	Service       string `json:"service,omitempty"`
	Target        string `json:"target"`
	Kind          string `json:"kind,omitempty"`
	Credential    string `json:"credential"`
	Outcome       string `json:"outcome"` // success | failure | lockout | cooldown | blocked | error
	Status        int    `json:"status,omitempty"`
	Location      string `json:"location,omitempty"`
	BodyHash      string `json:"body_hash,omitempty"`
	BodySize      int    `json:"body_size,omitempty"`
	WAF           bool   `json:"waf,omitempty"`
	CooldownUntil string `json:"cooldown_until,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// CredMatrixResult is the bounded matrix outcome.
type CredMatrixResult struct {
	TaskID       int64                `json:"task_id,omitempty"`
	Targets      int                  `json:"targets"`
	Attempts     int                  `json:"attempts"`
	Deduplicated int                  `json:"deduplicated"`
	HitLimit     bool                 `json:"hit_limit"`
	Positive     []CredMatrixEvidence `json:"positive"`
	Negative     []CredMatrixEvidence `json:"negative"`
	Skipped      []CredMatrixEvidence `json:"skipped"`
}

// CredMatrixRunner performs the matrix over explicit targets and accounts. It
// is independent of the ToolSet so the same logic is used by the tool and the
// focused tests. Client must be target-gated and task-scoped; ScopeCheck, when
// non-nil, is the fail-closed target/egress pre-check run before every request.
type CredMatrixRunner struct {
	TaskID      int64
	Targets     []CredMatrixTarget
	Accounts    []db.TaskCredential
	Client      *http.Client
	Guard       *guard.CooldownGuard
	MaxAttempts int
	Timeout     time.Duration
	ScopeCheck  func(ctx context.Context, rawURL string) error
}

type credMatrixAccount struct {
	raw     db.TaskCredential
	key     string
	label   string
	secrets []string
}

type credMatrixTarget struct {
	raw        CredMatrixTarget
	url        string
	display    string
	service    string
	domain     string
	kind       string
	serviceKey string
	guardKey   string
}

type credMatrixForm struct {
	url       string
	kind      string // form | basic
	form      probe.LoginForm
	userField string
	passField string
	fields    map[string]string
}

// credMatrixGuards keeps one in-memory cooldown guard per task. The guard is
// reused across matrix calls so a lockout triggered by one call pauses the next
// call against that target until expiry.
var credMatrixGuards sync.Map

func credMatrixGuard(taskID int64) *guard.CooldownGuard {
	if v, ok := credMatrixGuards.Load(taskID); ok {
		return v.(*guard.CooldownGuard)
	}
	g := guard.NewCooldownGuard(guard.DefaultCooldownPolicy(), nil)
	actual, _ := credMatrixGuards.LoadOrStore(taskID, g)
	return actual.(*guard.CooldownGuard)
}

// credentialMatrix is the worker/planner tool over CredMatrixRunner.
func (t *ToolSet) credentialMatrix() actool.CoreTool {
	return writeTool(credMatrixToolName,
		"Run a bounded credential-reuse matrix over this task's recorded test accounts and discovered login portals/intranet services. Each request respects the target gate and task scope, pauses on WAF/lockout cooldowns, and identical credential/service pairs are tried once. Returns positive and negative evidence with masked credential identifiers only; passwords remain in the task credential store.",
		obj(map[string]any{
			"targets":      str("JSON array of targets: [{service, url, domain, kind, username_field, password_field}]. kind is auto/form/basic (default auto). Up to 20 targets."),
			"max_attempts": intp("maximum credential submissions across all targets (default 24, 1..100)"),
			"timeout_ms":   intp("per-request timeout in milliseconds (default 8000, 500..60000)"),
		}, "targets"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf(credMatrixToolName + " is not enabled: task store is not initialized"), nil
			}
			taskID := t.taskID
			if taskID <= 0 {
				var err error
				taskID, err = t.ts.TaskID()
				if err != nil || taskID <= 0 {
					return actool.Errorf(credMatrixToolName + " is only available inside a task"), nil
				}
				t.taskID = taskID
			}
			var a struct {
				Targets     json.RawMessage `json:"targets"`
				MaxAttempts int             `json:"max_attempts"`
				TimeoutMS   int             `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			targets, err := parseCredMatrixTargets(a.Targets)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			accounts, err := t.ts.TaskCredentials(taskID)
			if err != nil {
				return actool.Errorf(credMatrixToolName + " failed to read task credentials: " + err.Error()), nil
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = credMatrixDefaultTimeout
			}
			if timeout > credMatrixMaxTimeout {
				timeout = credMatrixMaxTimeout
			}
			runner := &CredMatrixRunner{
				TaskID:      taskID,
				Targets:     targets,
				Accounts:    accounts,
				Client:      t.probeHTTPClient(ctx, credMatrixToolName),
				Guard:       credMatrixGuard(taskID),
				MaxAttempts: clampInt(a.MaxAttempts, 1, credMatrixMaxTries, credMatrixDefaultTries),
				Timeout:     timeout,
				ScopeCheck:  credMatrixScopeCheck(ctx),
			}
			return jsonResult(runner.Run(ctx))
		})
}

func clampInt(n, lo, hi, def int) int {
	if n == 0 {
		n = def
	}
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

func parseCredMatrixTargets(raw json.RawMessage) ([]CredMatrixTarget, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("targets is required")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, fmt.Errorf("targets: %w", err)
		}
		trimmed = []byte(strings.TrimSpace(s))
	}
	var out []CredMatrixTarget
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return nil, fmt.Errorf("targets must be a JSON array: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("targets is required")
	}
	if len(out) > credMatrixMaxTargets {
		out = out[:credMatrixMaxTargets]
	}
	return out, nil
}

// credMatrixScopeCheck builds the fail-closed pre-check run before each HTTP
// request: target gate first, then the task's frozen sandbox egress scope.
func credMatrixScopeCheck(ctx context.Context) func(context.Context, string) error {
	return func(ctx context.Context, rawURL string) error {
		if err := credMatrixGateCheck(ctx, credMatrixToolName, rawURL); err != nil {
			return err
		}
		info, ok := SandboxRunInfoFromContext(ctx)
		if !ok {
			if SandboxRequired() {
				return errors.New("sandbox required but task scope context is missing")
			}
			return nil
		}
		pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
		if err != nil {
			return err
		}
		return pol.CheckURL(ctx, rawURL)
	}
}

// credMatrixGateCheck refuses a URL the target gate would block or has not
// approved yet. It never creates an approval request and never waits.
func credMatrixGateCheck(ctx context.Context, toolName, rawURL string) error {
	scope, ok := intercept.TargetScopeFromContext(ctx)
	if !ok || scope.Enabled == nil || !scope.Enabled() {
		return nil
	}
	if scope.Interceptor == nil {
		return errors.New(intercept.TargetGateUnavailable + ": target gate is not attached")
	}
	input, _ := json.Marshal(map[string]string{"url": rawURL})
	reqs, res := scope.Interceptor.CheckTargets(ctx, scope, toolName, input)
	if res.Code != "" {
		if res.Reason != "" {
			return errors.New(res.Code + ": " + res.Reason)
		}
		return errors.New(res.Code)
	}
	if len(reqs) > 0 {
		return fmt.Errorf("%s: %s is not approved for this task scope; approve the target and retry", intercept.TargetApprovalPending, rawURL)
	}
	return nil
}

// Run executes the bounded matrix and returns positive, negative and skipped
// evidence. It never writes credentials to any store or output field.
func (r *CredMatrixRunner) Run(ctx context.Context) (res CredMatrixResult) {
	res = CredMatrixResult{TaskID: r.TaskID, Targets: len(r.Targets)}
	if r.Guard == nil {
		r.Guard = guard.NewCooldownGuard(guard.DefaultCooldownPolicy(), nil)
	}
	maxAttempts := r.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = credMatrixDefaultTries
	}
	if maxAttempts > credMatrixMaxTries {
		maxAttempts = credMatrixMaxTries
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = credMatrixDefaultTimeout
	}
	if timeout > credMatrixMaxTimeout {
		timeout = credMatrixMaxTimeout
	}
	client := r.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	noRedirect := credMatrixNoRedirectClient(client)

	accounts := credMatrixAccounts(r.Accounts)
	var secrets []string
	for _, a := range accounts {
		secrets = append(secrets, a.secrets...)
	}
	scrub := func(s string) string { return credMatrixScrub(s, secrets) }
	defer func() {
		scrubList := func(list []CredMatrixEvidence) {
			for i := range list {
				list[i].Service = scrub(list[i].Service)
				list[i].Target = scrub(list[i].Target)
				list[i].Location = scrub(list[i].Location)
				list[i].Reason = scrub(list[i].Reason)
			}
		}
		scrubList(res.Positive)
		scrubList(res.Negative)
		scrubList(res.Skipped)
	}()

	targets := credMatrixNormalizeTargets(r.Targets)
	seenPairs := map[string]bool{}
	formCache := map[string]*credMatrixForm{}
	formCacheErr := map[string]string{}

	for _, tgt := range targets {
		if tgt.url == "" {
			res.Skipped = append(res.Skipped, CredMatrixEvidence{
				Service: tgt.service, Target: scrub(tgt.display), Credential: "-",
				Outcome: "blocked", Reason: "invalid target URL",
			})
			continue
		}
		if ctx.Err() != nil {
			res.Skipped = append(res.Skipped, CredMatrixEvidence{
				Service: tgt.service, Target: tgt.display, Credential: "-",
				Outcome: "error", Reason: "cancelled",
			})
			return res
		}
		cooling := false
		if blocked, until, reason := r.Guard.Check(r.TaskID, tgt.guardKey); blocked {
			res.Skipped = append(res.Skipped, CredMatrixEvidence{
				Service: tgt.service, Target: tgt.display, Credential: "-",
				Outcome: "cooldown", CooldownUntil: until.UTC().Format(time.RFC3339),
				Reason: scrub(reason),
			})
			continue
		}

		prep, ok := formCache[tgt.serviceKey]
		if !ok {
			if msg, failed := formCacheErr[tgt.serviceKey]; failed {
				res.Skipped = append(res.Skipped, CredMatrixEvidence{
					Service: tgt.service, Target: tgt.display, Credential: "-",
					Outcome: "error", Reason: scrub(msg),
				})
				continue
			}
			prepared, cooldown, err := r.prepareTarget(ctx, client, tgt, timeout, scrub)
			if cooldown {
				cooling = true
			}
			if err != nil {
				reason := scrub(err.Error())
				formCacheErr[tgt.serviceKey] = reason
				res.Skipped = append(res.Skipped, CredMatrixEvidence{
					Service: tgt.service, Target: tgt.display, Credential: "-",
					Outcome: "error", Reason: reason,
				})
				continue
			}
			prep = prepared
			formCache[tgt.serviceKey] = prep
		}
		if cooling {
			// prepareTarget entered a WAF cooldown on the page fetch: no login
			// submissions against this target until it expires.
			_, until, reason := r.Guard.Check(r.TaskID, tgt.guardKey)
			res.Skipped = append(res.Skipped, CredMatrixEvidence{
				Service: tgt.service, Target: tgt.display, Credential: "-",
				Outcome: "cooldown", CooldownUntil: until.UTC().Format(time.RFC3339),
				Reason: scrub(reason),
			})
			continue
		}

		for _, acct := range accounts {
			if tgt.domain != "" && !strings.EqualFold(tgt.domain, acct.raw.Domain) {
				continue
			}
			pairKey := tgt.serviceKey + "|" + acct.key
			if seenPairs[pairKey] {
				res.Deduplicated++
				continue
			}
			seenPairs[pairKey] = true
			if res.Attempts >= maxAttempts {
				res.HitLimit = true
				break
			}
			if ctx.Err() != nil {
				res.Skipped = append(res.Skipped, CredMatrixEvidence{
					Service: tgt.service, Target: tgt.display, Credential: acct.label,
					Outcome: "error", Reason: "cancelled",
				})
				return res
			}
			if blocked, until, reason := r.Guard.Check(r.TaskID, tgt.guardKey); blocked {
				res.Skipped = append(res.Skipped, CredMatrixEvidence{
					Service: tgt.service, Target: tgt.display, Kind: prep.kind, Credential: acct.label,
					Outcome: "cooldown", CooldownUntil: until.UTC().Format(time.RFC3339),
					Reason: scrub(reason),
				})
				cooling = true
				break
			}
			ev, attemptCooldown := r.attempt(ctx, client, noRedirect, tgt, prep, acct, timeout, scrub)
			res.Attempts++
			switch ev.Outcome {
			case "success":
				res.Positive = append(res.Positive, ev)
			case "failure", "lockout":
				res.Negative = append(res.Negative, ev)
			default:
				res.Skipped = append(res.Skipped, ev)
			}
			if attemptCooldown {
				cooling = true
				if blocked, until, reason := r.Guard.Check(r.TaskID, tgt.guardKey); blocked {
					res.Skipped = append(res.Skipped, CredMatrixEvidence{
						Service: tgt.service, Target: tgt.display, Kind: prep.kind, Credential: "-",
						Outcome: "cooldown", CooldownUntil: until.UTC().Format(time.RFC3339),
						Reason: scrub(reason),
					})
				}
				break
			}
		}
		if res.HitLimit {
			break
		}
		_ = cooling
	}
	return res
}

func credMatrixAccounts(in []db.TaskCredential) []credMatrixAccount {
	out := make([]credMatrixAccount, 0, len(in))
	for _, c := range in {
		pass := strings.TrimSpace(c.Password)
		if pass == "" {
			continue // placeholder account: no password set yet; do not submit blank
		}
		sum := sha256.Sum256([]byte(pass))
		key := strings.ToLower(strings.TrimSpace(c.Domain)) + "|" + strings.ToLower(strings.TrimSpace(c.Username)) + "|" + hex.EncodeToString(sum[:])
		out = append(out, credMatrixAccount{
			raw:     c,
			key:     key,
			label:   credMatrixMaskUsername(c.Username) + "@" + strings.TrimSpace(c.Domain),
			secrets: []string{pass},
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

func credMatrixMaskUsername(username string) string {
	u := strings.TrimSpace(username)
	if u == "" {
		return "***"
	}
	if len(u) <= 2 {
		return "***"
	}
	return u[:1] + "***"
}

func credMatrixNormalizeTargets(in []CredMatrixTarget) []credMatrixTarget {
	out := make([]credMatrixTarget, 0, len(in))
	for _, raw := range in {
		kind := strings.ToLower(strings.TrimSpace(raw.Kind))
		if kind == "" {
			kind = "auto"
		}
		if kind != "auto" && kind != "form" && kind != "basic" {
			kind = "auto"
		}
		service := strings.TrimSpace(raw.Service)
		u, err := url.Parse(strings.TrimSpace(raw.URL))
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			out = append(out, credMatrixTarget{raw: raw, service: service, display: strings.TrimSpace(raw.URL), kind: kind})
			continue
		}
		u.User = nil // credentials come from the task store, never URL userinfo
		u.Fragment = ""
		canonical := u.String()
		host := strings.ToLower(u.Host)
		if u.Port() == "" {
			if u.Scheme == "https" {
				host += ":443"
			} else {
				host += ":80"
			}
		}
		guardKey := strings.ToLower(u.Scheme) + "://" + host
		domain := strings.TrimSpace(raw.Domain)
		serviceKey := kind + "|" + strings.ToLower(canonical) + "|" + strings.ToLower(domain)
		if service == "" {
			service = canonical
		}
		out = append(out, credMatrixTarget{
			raw: raw, url: canonical, display: canonical, service: service,
			domain: domain, kind: kind, serviceKey: serviceKey, guardKey: guardKey,
		})
	}
	return out
}

func credMatrixNoRedirectClient(base *http.Client) *http.Client {
	c := *base
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func (r *CredMatrixRunner) scopeOK(ctx context.Context, rawURL string) error {
	if r.ScopeCheck != nil {
		return r.ScopeCheck(ctx, rawURL)
	}
	return nil
}

// prepareTarget fetches a login page once per service and resolves whether it
// is a form login or HTTP Basic endpoint. A WAF cooldown on the page fetch is
// reported so no credential submissions follow.
func (r *CredMatrixRunner) prepareTarget(ctx context.Context, client *http.Client, tgt credMatrixTarget, timeout time.Duration, scrub func(string) string) (*credMatrixForm, bool, error) {
	if tgt.kind == "basic" {
		return &credMatrixForm{url: tgt.url, kind: "basic", fields: map[string]string{}}, false, nil
	}
	if err := r.scopeOK(ctx, tgt.url); err != nil {
		return nil, false, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, tgt.url, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, errors.New(scrub(err.Error()))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, credMatrixMaxBodyBytes))
	bodyStr := string(body)
	if r.Guard.RecordWAF(r.TaskID, tgt.guardKey, resp.StatusCode, bodyStr) {
		return &credMatrixForm{url: tgt.url, kind: "form", fields: map[string]string{}}, true, nil
	}
	if resp.StatusCode == http.StatusUnauthorized && strings.Contains(strings.ToLower(resp.Header.Get("WWW-Authenticate")), "basic") {
		return &credMatrixForm{url: tgt.url, kind: "basic", fields: map[string]string{}}, false, nil
	}
	forms := probe.ParseLoginForms(bodyStr)
	if len(forms) == 0 {
		return nil, false, fmt.Errorf("no login form found at %s", tgt.url)
	}
	form := forms[0]
	action := strings.TrimSpace(form.Action)
	if action == "" {
		action = tgt.url
	}
	base, err := url.Parse(tgt.url)
	if err != nil {
		return nil, false, err
	}
	actionRef, err := url.Parse(action)
	if err != nil {
		return nil, false, fmt.Errorf("invalid form action %q", action)
	}
	resolved := base.ResolveReference(actionRef)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return nil, false, fmt.Errorf("form action %q is not http/https", resolved.String())
	}
	resolved.User = nil
	userField, passField := form.UserField, form.PassField
	if tgt.raw.UsernameField != "" {
		userField = strings.TrimSpace(tgt.raw.UsernameField)
	}
	if tgt.raw.PasswordField != "" {
		passField = strings.TrimSpace(tgt.raw.PasswordField)
	}
	if userField == "" {
		userField = credMatrixPickUserField(form.Fields)
	}
	if userField == "" || passField == "" {
		return nil, false, errors.New("login form has no usable username/password field")
	}
	hidden := credMatrixHiddenInputs(bodyStr)
	return &credMatrixForm{
		url:       resolved.String(),
		kind:      "form",
		form:      form,
		userField: userField,
		passField: passField,
		fields:    hidden,
	}, false, nil
}

func credMatrixPickUserField(fields map[string]string) string {
	for _, candidate := range []string{"username", "user", "email", "login", "user_name", "userid", "user_id"} {
		for name, typ := range fields {
			if typ == "password" || typ == "hidden" || typ == "submit" {
				continue
			}
			if strings.EqualFold(name, candidate) {
				return name
			}
		}
	}
	for name, typ := range fields {
		if typ == "text" || typ == "email" {
			return name
		}
	}
	return ""
}

var (
	credInputTagRe    = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	credFieldNameRe   = regexp.MustCompile(`(?is)\bname\s*=\s*["']([^"']+)["']`)
	credFieldValueRe  = regexp.MustCompile(`(?is)\bvalue\s*=\s*["']([^"']*)["']`)
	credFieldTypeRe   = regexp.MustCompile(`(?is)\btype\s*=\s*["']([^"']*)["']`)
	credURLUserinfoRe = regexp.MustCompile(`(?i)([a-z][a-z0-9+.\-]*://)[^\s/@]+@`)
)

func credMatrixHiddenInputs(html string) map[string]string {
	out := map[string]string{}
	for _, tag := range credInputTagRe.FindAllString(html, -1) {
		nm := credFieldNameRe.FindStringSubmatch(tag)
		if len(nm) < 2 || nm[1] == "" {
			continue
		}
		typ := ""
		if m := credFieldTypeRe.FindStringSubmatch(tag); len(m) >= 2 {
			typ = strings.ToLower(strings.TrimSpace(m[1]))
		}
		if typ != "hidden" {
			continue
		}
		val := ""
		if m := credFieldValueRe.FindStringSubmatch(tag); len(m) >= 2 {
			val = m[1]
		}
		out[nm[1]] = val
	}
	return out
}

func (r *CredMatrixRunner) attempt(ctx context.Context, client, noRedirect *http.Client, tgt credMatrixTarget, prep *credMatrixForm, acct credMatrixAccount, timeout time.Duration, scrub func(string) string) (CredMatrixEvidence, bool) {
	ev := CredMatrixEvidence{
		Service: tgt.service, Target: tgt.display, Kind: prep.kind,
		Credential: acct.label,
	}
	var resp *http.Response
	var err error
	if prep.kind == "basic" {
		if err := r.scopeOK(ctx, prep.url); err != nil {
			ev.Outcome, ev.Reason = "blocked", scrub(err.Error())
			return ev, false
		}
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		var req *http.Request
		req, err = http.NewRequestWithContext(reqCtx, http.MethodGet, prep.url, nil)
		if err == nil {
			req.SetBasicAuth(acct.raw.Username, acct.raw.Password)
			resp, err = noRedirect.Do(req)
		}
	} else {
		if err := r.scopeOK(ctx, prep.url); err != nil {
			ev.Outcome, ev.Reason = "blocked", scrub(err.Error())
			return ev, false
		}
		vals := url.Values{}
		for k, v := range prep.fields {
			vals.Set(k, v)
		}
		for _, c := range prep.form.Csrf {
			if _, ok := vals[c]; !ok {
				vals.Set(c, "")
			}
		}
		vals.Set(prep.userField, acct.raw.Username)
		vals.Set(prep.passField, acct.raw.Password)
		method := strings.ToUpper(prep.form.Method)
		if method == "" || method == "GET" {
			method = http.MethodPost
		}
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		var req *http.Request
		req, err = http.NewRequestWithContext(reqCtx, method, prep.url, strings.NewReader(vals.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err = noRedirect.Do(req)
		}
	}
	if err != nil {
		ev.Outcome = "error"
		ev.Reason = scrub(err.Error())
		return ev, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, credMatrixMaxBodyBytes))
	bodyStr := string(body)
	sum := sha256.Sum256(body)
	ev.Status = resp.StatusCode
	ev.Location = scrub(resp.Header.Get("Location"))
	ev.BodyHash = hex.EncodeToString(sum[:])
	ev.BodySize = len(body)
	lockout := credMatrixLockoutMarker(bodyStr)
	success := credMatrixLoginSuccess(resp.StatusCode, bodyStr, ev.Location) && !lockout
	if lockout {
		ev.Outcome = "lockout"
	} else if success {
		ev.Outcome = "success"
	} else {
		ev.Outcome = "failure"
	}
	wafCooldown := r.Guard.RecordWAF(r.TaskID, tgt.guardKey, resp.StatusCode, bodyStr)
	loginCooldown := r.Guard.RecordLogin(r.TaskID, tgt.guardKey, success, resp.StatusCode, bodyStr)
	if wafCooldown || loginCooldown {
		if blocked, until, _ := r.Guard.Check(r.TaskID, tgt.guardKey); blocked {
			ev.CooldownUntil = until.UTC().Format(time.RFC3339)
		}
		return ev, true
	}
	return ev, false
}

var credMatrixLockoutMarkers = []string{
	"account locked", "too many attempts", "try again later", "locked out", "account is locked",
}

var credMatrixFailureMarkers = []string{
	"invalid username", "invalid password", "invalid credentials",
	"incorrect username", "incorrect password",
	"login failed", "bad credentials", "authentication failed", "wrong password",
	"access denied", "sign in failed", "unable to sign in",
}

func credMatrixLockoutMarker(body string) bool {
	lower := strings.ToLower(body)
	for _, m := range credMatrixLockoutMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func credMatrixLoginSuccess(status int, body, location string) bool {
	if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusLocked || status == http.StatusPreconditionFailed {
		return false
	}
	if status >= 300 && status < 400 {
		loc := strings.ToLower(location)
		if strings.Contains(loc, "login") || strings.Contains(loc, "signin") || strings.Contains(loc, "auth") || strings.Contains(loc, "error") {
			return false
		}
		return true
	}
	if status < 200 || status >= 300 {
		return false
	}
	lower := strings.ToLower(body)
	for _, m := range credMatrixFailureMarkers {
		if strings.Contains(lower, m) {
			return false
		}
	}
	if len(probe.ParseLoginForms(body)) > 0 {
		return false
	}
	return true
}

func credMatrixScrub(text string, secrets []string) string {
	if text == "" {
		return text
	}
	out := credURLUserinfoRe.ReplaceAllString(text, "${1}[REDACTED]@")
	for _, s := range secrets {
		if len(s) >= 2 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	return out
}
