package agent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/egress"
	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/probe"
	"github.com/syrex1013/ThreatX/sandbox"
)

// probeHTTPClient builds the scope-gated HTTP client every probe tool uses.
// It mirrors withWebFetch: the same pinned target-gate dialer, the same
// sandbox egress policy in required mode, and the same redirect gate. The
// timeout bounds one call; a probe tool never holds a connection longer.
func (t *ToolSet) probeBaseDial(ctx context.Context, toolName string, scoped bool) func(context.Context, string, string) (net.Conn, error) {
	dialer := intercept.PinnedDialer(toolName, scoped)
	if SandboxRequired() {
		info, _ := SandboxRunInfoFromContext(ctx)
		pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
		if err != nil {
			pol, _ = sandbox.NewEgressPolicy(info.TaskID, nil, nil, nil)
		}
		dialer = sandboxScopeDialContext(pol, dialer)
	}
	return dialer
}

// egressGate returns the task's loopback egress proxy when a persisted egress
// route exists. Proxies are cached per tool name so the scope gate sees the
// calling tool; a changed stored plan rebuilds them.
func (t *ToolSet) egressGate(ctx context.Context, toolName string, scoped bool) *egress.GateProxy {
	if t.as == nil || t.taskID <= 0 {
		return nil
	}
	rec, err := t.as.GetTaskEgressRoute(t.taskID)
	if err != nil || rec == nil || len(rec.Plan) == 0 {
		return nil
	}
	plan, err := egress.UnmarshalStored(t.taskID, rec.Plan)
	if err != nil || plan == nil {
		return nil
	}
	raw := string(rec.Plan)
	t.egressMu.Lock()
	defer t.egressMu.Unlock()
	if t.egressRaw != raw {
		for _, p := range t.egressProxies {
			_ = p.Close()
		}
		t.egressProxies = map[string]*egress.GateProxy{}
		t.egressRaw = raw
	}
	if p := t.egressProxies[toolName]; p != nil {
		return p
	}
	// Gate proxy requests carry a fresh server context; retain the agent scope
	// and sandbox policy captured when the proxy was built.
	captured := context.WithoutCancel(ctx)
	base := t.probeBaseDial(captured, toolName, scoped)
	gate := func(_ context.Context, network, addr string) (net.Conn, error) {
		return base(captured, network, addr)
	}
	gp, err := egress.StartGateProxy(context.Background(), gate, plan)
	if err != nil {
		return nil
	}
	t.egressProxies[toolName] = gp
	return gp
}

// CloseEgressProxies tears down all cached per-task egress gate proxies.
func (t *ToolSet) CloseEgressProxies() {
	t.egressMu.Lock()
	defer t.egressMu.Unlock()
	for _, p := range t.egressProxies {
		_ = p.Close()
	}
	t.egressProxies = nil
	t.egressRaw = ""
}

// probeHTTPClient builds the scope-gated HTTP client every probe tool uses.
// It mirrors withWebFetch: the same pinned target-gate dialer, the same
// sandbox egress policy in required mode, and the same redirect gate. The
// timeout bounds one call; a probe tool never holds a connection longer.
// When the task has a persisted egress route, traffic goes through its
// loopback gate proxy so the route's proxy pool or SSH jump chain is used.
func (t *ToolSet) probeHTTPClient(ctx context.Context, toolName string) *http.Client {
	_, scoped := intercept.TargetScopeFromContext(ctx)
	var client *http.Client
	if gp := t.egressGate(ctx, toolName, scoped); gp != nil {
		pu, _ := url.Parse(gp.URL())
		client = &http.Client{
			Timeout:       30 * time.Second,
			Transport:     &http.Transport{Proxy: http.ProxyURL(pu)},
			CheckRedirect: intercept.RedirectCheck(toolName),
		}
	} else {
		client = &http.Client{
			Timeout:       30 * time.Second,
			Transport:     &http.Transport{DialContext: t.probeBaseDial(ctx, toolName, scoped)},
			CheckRedirect: intercept.RedirectCheck(toolName),
		}
	}
	return withSessionAuth(withCooldown(client, t.taskID))
}

// probeHTTPClientForRole is probeHTTPClient with an optional SessionVault role
// handle: credentials are injected in memory and never shown to the agent.
func (t *ToolSet) probeHTTPClientForRole(ctx context.Context, toolName, role string) *http.Client {
	client := t.probeHTTPClient(ctx, toolName)
	if role = strings.TrimSpace(role); role != "" {
		client = withRoleSession(client, t.taskID, role, t.sessionVault)
	}
	return client
}

// probeDialer returns the TCP dialer for raw-wire and TCP probes: the target
// gate first, sandbox egress policy second. With an egress route it tunnels
// through the loopback gate proxy.
func (t *ToolSet) probeDialer(ctx context.Context, toolName string) probe.DialFunc {
	_, scoped := intercept.TargetScopeFromContext(ctx)
	if gp := t.egressGate(ctx, toolName, scoped); gp != nil {
		return probe.DialFunc(func(callCtx context.Context, network, addr string) (net.Conn, error) {
			return gp.DialContext(callCtx, network, addr)
		})
	}
	base := t.probeBaseDial(ctx, toolName, scoped)
	return probe.DialFunc(func(callCtx context.Context, network, addr string) (net.Conn, error) {
		return base(callCtx, network, addr)
	})
}

func (t *ToolSet) raceHTTP() actool.CoreTool {
	return writeTool("race_http",
		"Fire the same HTTP request in synchronized bursts to test for race conditions (double-spend, coupon reuse, limit bypass). Each round releases `width` requests through one barrier so they reach the server together. `rounds` is clamped to 1..25, `width` to 2..50. Reports every response's status/size/body hash/timing and flags any round whose responses diverged. A divergence is the precondition for a race, not proof of one; tighten the width/rounds and verify against the application's expected state.",
		obj(map[string]any{
			"url":     str("request URL (must be in task scope)"),
			"method":  str("HTTP method (default GET)"),
			"headers": jsonobj("optional JSON object of request headers"),
			"body":    str("optional request body"),
			"rounds":  intp("number of synchronized bursts, 1..25 (default 1)"),
			"width":   intp("requests per burst, 2..50 (default 10)"),
			"role":    str("optional SessionVault role handle (e.g. userA); credentials injected in memory"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL     string          `json:"url"`
				Method  string          `json:"method"`
				Headers json.RawMessage `json:"headers"`
				Body    string          `json:"body"`
				Rounds  int             `json:"rounds"`
				Width   int             `json:"width"`
				Role    string          `json:"role"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url is required"), nil
			}
			req := probe.RaceRequest{Method: a.Method, URL: a.URL, Body: []byte(a.Body)}
			if len(a.Headers) > 0 {
				req.Header = http.Header{}
				var hdr map[string]string
				if err := json.Unmarshal(a.Headers, &hdr); err == nil {
					for k, v := range hdr {
						req.Header.Set(k, v)
					}
				}
			}
			res, err := probe.Race(ctx, t.probeHTTPClientForRole(ctx, "race_http", a.Role), req, a.Rounds, a.Width, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, _ := json.MarshalIndent(res, "", "  ")
			return actool.Text(string(out)), nil
		})
}

func (t *ToolSet) desyncProbe() actool.CoreTool {
	return writeTool("desync_probe",
		"Compare a baseline HTTP/1.1 request with its framing mutations (CL.TE, TE.CL, obfuscated TE, duplicate CL) on the raw wire to look for HTTP request smuggling disagreement. Returns each response and the labels whose answers differed from the baseline. A framing difference is a discrepancy to investigate, not proof of a smuggling primitive.",
		obj(map[string]any{
			"url": str("http:// or https:// URL in task scope"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			ex, err := probe.Desync(ctx, t.probeDialer(ctx, "desync_probe"), a.URL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{"exchanges": ex, "differing": probe.FramingDiffer(ex)}
			b, _ := json.MarshalIndent(out, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func (t *ToolSet) wafDifferential() actool.CoreTool {
	return writeTool("waf_differential",
		"Send one benign baseline request and bounded attack-shaped mutations (SQLi, XSS, traversal, command injection) to a URL and report baseline vs mutation outcomes. blocked means the mutation was rejected while baseline succeeded — WAF working, not a bypass. differing is a softer signal only when baseline failed and mutation succeeded, or bodies/status diverge; it is never proof of injection or RCE without execution or side-effect evidence.",
		obj(map[string]any{
			"url": str("URL in task scope"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			d, err := probe.WAFDifferential(ctx, t.probeHTTPClient(ctx, "waf_differential"), a.URL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(d.Blocked) > 0 {
				if u, uerr := url.Parse(a.URL); uerr == nil && u.Hostname() != "" {
					t.recordHostNegative(u.Hostname(), "WAF payload differential on "+u.Path, "blocked mutations: "+strings.Join(d.Blocked, ", "))
				}
			}
			b, _ := json.MarshalIndent(d, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func (t *ToolSet) wafProbe() actool.CoreTool {
	return writeTool("waf_probe",
		"Send one bounded benign request to a URL and fingerprint the WAF/deception product from its response headers, body and status (Cloudflare, AWS WAF, Akamai, Imperva, ModSecurity/CRS, SafeLine, Alibaba Cloud WAF; Cowrie/ThreatXPot honeypot markers).",
		obj(map[string]any{
			"url":  str("URL in task scope"),
			"role": str("optional SessionVault role handle (e.g. userA)"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL  string `json:"url"`
				Role string `json:"role"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			resp, err := t.probeHTTPClientForRole(ctx, "waf_probe", a.Role).Do(req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer resp.Body.Close()
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
			obs := probe.Observation{StatusCode: resp.StatusCode, Header: resp.Header, Body: string(bodyBytes)}
			matches := probe.Analyze(obs)
			if len(matches) > 0 {
				if u, uerr := url.Parse(a.URL); uerr == nil && u.Hostname() != "" {
					vendors := make([]string, 0, len(matches))
					for _, m := range matches {
						vendors = append(vendors, m.Kind+":"+m.Vendor)
					}
					t.recordHostNegative(u.Hostname(), "WAF/deception signature on "+u.Path, "detected "+strings.Join(vendors, ", ")+"; pivot to evasion/alternate origins")
				}
			}
			out := map[string]any{"status": resp.StatusCode, "matches": matches}
			b, _ := json.MarshalIndent(out, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func (t *ToolSet) ssrfProbe() actool.CoreTool {
	return writeTool("ssrf_probe",
		"Probe an SSRF sink: either a candidate parameter/header on a target URL, or (with no arguments) which internal/metadata destinations are reachable from this host. With base_url the tool injects each of the 16 bounded internal/metadata destinations (loopback, private ranges, cloud metadata) into the chosen parameter or header and reports each response's status/size/snippet. Does not follow redirects. A reachable internal answer is a signal to verify, not proof of SSRF.",
		obj(map[string]any{
			"base_url": str("optional target endpoint in task scope carrying the candidate sink"),
			"param":    str("query parameter to inject into (with base_url)"),
			"header":   str("header name to inject into (with base_url; e.g. X-Forwarded-For, Referer)"),
			"method":   str("optional HTTP method with base_url (default GET)"),
			"limits":   str("optional comma-separated labels to restrict the probe"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				BaseURL string `json:"base_url"`
				Param   string `json:"param"`
				Header  string `json:"header"`
				Method  string `json:"method"`
				Limits  string `json:"limits"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			client := t.probeHTTPClient(ctx, "ssrf_probe")
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			if client.Timeout == 0 {
				client.Timeout = 10 * time.Second
			}
			var out any
			if strings.TrimSpace(a.BaseURL) != "" {
				targets, err := probe.SSRFInjectTargets(a.BaseURL, a.Param, a.Header, a.Method)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out = map[string]any{"mode": "inject", "results": probe.SSRFProbe(ctx, client, filterSSRFLabels(targets, a.Limits))}
			} else {
				out = map[string]any{"mode": "reachability", "results": probe.SSRFProbe(ctx, client, filterSSRFLabels(probe.SSRFTargets(), a.Limits))}
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			return actool.Text(string(b)), nil
		})
}

// filterSSRFLabels optionally restricts probe destinations to a
// comma-separated list of labels. Empty input keeps every destination.
func filterSSRFLabels(targets []probe.SSRFProbeTarget, limits string) []probe.SSRFProbeTarget {
	limits = strings.TrimSpace(limits)
	if limits == "" {
		return targets
	}
	want := map[string]bool{}
	for _, l := range strings.Split(limits, ",") {
		if l = strings.TrimSpace(strings.ToLower(l)); l != "" {
			want[l] = true
		}
	}
	var out []probe.SSRFProbeTarget
	for _, t := range targets {
		if want[strings.ToLower(t.Label)] {
			out = append(out, t)
		}
	}
	return out
}

func (t *ToolSet) dirProbe() actool.CoreTool {
	return writeTool("dir_probe",
		"Probe a bounded built-in or supplied wordlist against a base URL, capped in concurrency, and report non-404 answers with normalized fingerprints so a soft-404 page is visible.",
		obj(map[string]any{
			"base_url":    str("base URL in task scope"),
			"words":       str("optional comma-separated wordlist (default bounded built-in list)"),
			"concurrency": intp("parallel requests, 1..16 (default 4)"),
			"role":        str("optional SessionVault role handle (e.g. userA)"),
		}, "base_url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				BaseURL     string `json:"base_url"`
				Words       string `json:"words"`
				Concurrency int    `json:"concurrency"`
				Role        string `json:"role"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			var words []string
			if strings.TrimSpace(a.Words) != "" {
				for _, w := range strings.Split(a.Words, ",") {
					if w = strings.TrimSpace(w); w != "" {
						words = append(words, w)
					}
				}
			}
			out, err := probe.DirProbe(ctx, t.probeHTTPClientForRole(ctx, "dir_probe", a.Role), a.BaseURL, words, a.Concurrency)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func (t *ToolSet) expandCIDR() actool.CoreTool {
	return readTool("expand_cidr",
		"Expand one IPv4 CIDR into individual addresses, bounded by max_hosts (default 1024). Rejects an oversized prefix instead of allocating unbounded memory. Never leaves the given prefix.",
		obj(map[string]any{
			"cidr":      str("IPv4 CIDR, e.g. 192.168.0.0/29"),
			"max_hosts": intp("maximum addresses to expand (default 1024)"),
		}, "cidr"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CIDR     string `json:"cidr"`
				MaxHosts int    `json:"max_hosts"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			ips, err := probe.ExpandCIDR(a.CIDR, a.MaxHosts)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.MarshalIndent(map[string]any{"count": len(ips), "addresses": ips}, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func (t *ToolSet) tcpProbe() actool.CoreTool {
	return writeTool("tcp_probe",
		"Connect to one host:port with a bounded timeout and capture an optional service banner (up to 1 KiB). A pure liveness check: it sends no data and never reads more than one banner read.",
		obj(map[string]any{
			"host":       str("hostname or IP"),
			"port":       intp("TCP port"),
			"timeout_ms": intp("connect/banner timeout in milliseconds (default 5000)"),
		}, "host", "port"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host      string `json:"host"`
				Port      int    `json:"port"`
				TimeoutMS int    `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = 5 * time.Second
			}
			res := probe.TCPProbe(ctx, t.probeDialer(ctx, "tcp_probe"), a.Host, a.Port, timeout)
			b, _ := json.MarshalIndent(res, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func (t *ToolSet) httpLoginCheck() actool.CoreTool {
	return writeTool("http_login_check",
		"Fetch a page, parse its login forms (credential fields and hidden CSRF fields), and submit one approved credential pair to the first form. Reports status/location/body hash; success is your call from the response, never asserted by the tool.",
		obj(map[string]any{
			"url":      str("page URL carrying the login form (task scope)"),
			"username": str("test credential username"),
			"password": str("test credential password"),
			"role":     str("optional SessionVault role handle for the resulting authenticated session"),
		}, "url", "username", "password"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL      string `json:"url"`
				Username string `json:"username"`
				Password string `json:"password"`
				Role     string `json:"role"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			client := t.probeHTTPClientForRole(ctx, "http_login_check", a.Role)
			resp, err := client.Get(a.URL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			resp.Body.Close()
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
			forms := probe.ParseLoginForms(string(bodyBytes))
			if len(forms) == 0 {
				return actool.Errorf("no login form with a password field found at " + a.URL), nil
			}
			outcome := probe.LoginCheck(ctx, client, a.URL, forms[0], a.Username, a.Password)
			b, _ := json.MarshalIndent(outcome, "", "  ")
			return actool.Text(string(b)), nil
		})
}

// fingerprintResponse analyzes already-captured response text/headers without
// sending any request: the passive half of WAF/honeypot detection.
func (t *ToolSet) fingerprintResponse() actool.CoreTool {
	return readTool("fingerprint_response",
		"Passively fingerprint a captured response (status, headers as JSON, body, optional service banner) for WAF and deception products. Sends NO network traffic.",
		obj(map[string]any{
			"headers": jsonobj("optional JSON object of response headers"),
			"body":    str("optional response body"),
			"banner":  str("optional service banner"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Headers json.RawMessage `json:"headers"`
				Body    string          `json:"body"`
				Banner  string          `json:"banner"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			obs := probe.Observation{Body: a.Body, Banner: a.Banner, Header: http.Header{}}
			if len(a.Headers) > 0 {
				var hdr map[string]string
				if err := json.Unmarshal(a.Headers, &hdr); err == nil {
					for k, v := range hdr {
						obs.Header.Set(k, v)
					}
				}
			}
			ms := probe.Analyze(obs)
			b, _ := json.MarshalIndent(map[string]any{"matches": ms}, "", "  ")
			return actool.Text(string(b)), nil
		})
}

// ephemeralGate starts a short-lived loopback gate proxy that enforces the
// target gate (and optional sandbox policy) and routes through the task's
// persisted egress plan. Callers must Close it.
func (t *ToolSet) ephemeralGate(ctx context.Context, toolName string) (*egress.GateProxy, error) {
	_, scoped := intercept.TargetScopeFromContext(ctx)
	var plan *egress.TaskRoutePlan
	if t.as != nil && t.taskID > 0 {
		if rec, err := t.as.GetTaskEgressRoute(t.taskID); err == nil && rec != nil && len(rec.Plan) > 0 {
			plan, _ = egress.UnmarshalStored(t.taskID, rec.Plan)
		}
	}
	captured := context.WithoutCancel(ctx)
	base := t.probeBaseDial(captured, toolName, scoped)
	gate := func(_ context.Context, network, addr string) (net.Conn, error) {
		return base(captured, network, addr)
	}
	return egress.StartGateProxy(context.Background(), gate, plan)
}
