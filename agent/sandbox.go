package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/probe"
	"github.com/syrex1013/ThreatX/sandbox"
)

// SandboxRunner is the minimal execution interface the agent package needs from
// the runner client (*sandbox.Client in production, fakes in unit tests).
type SandboxRunner interface {
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
}

// SandboxExecutor wires the panel's sandbox mode and runner client into agent tools.
type SandboxExecutor struct {
	Mode          string
	Runner        SandboxRunner
	OnUnavailable func(taskID string, err error)
}

var activeSandboxExecutor atomic.Pointer[SandboxExecutor]

// SetSandboxExecutor installs (or clears when nil) the process-wide sandbox executor.
func SetSandboxExecutor(ex *SandboxExecutor) {
	activeSandboxExecutor.Store(ex)
}

// CurrentSandboxExecutor returns the installed sandbox executor, if any.
func CurrentSandboxExecutor() *SandboxExecutor {
	return activeSandboxExecutor.Load()
}

// SandboxRequired reports whether the process-wide sandbox executor is in required mode.
func SandboxRequired() bool {
	ex := activeSandboxExecutor.Load()
	return ex != nil && ex.Mode == sandbox.ModeRequired
}

// SandboxRunInfo carries per-task sandbox metadata on context.Context.
type SandboxRunInfo struct {
	TaskID       string
	TaskDir      string // panel host path for /app/data/tasks/<id>
	ScopeDomains []string
	ScopeCIDRs   []string
	// RefreshScope, when set, reloads the task's operator-approved scope from
	// PostgreSQL so scope edits apply to running tasks on their next tool/exec
	// without restarting the task engine.
	RefreshScope func() ([]string, []string, error)
}

type sandboxCtxKey struct{}

// WithSandboxRunInfo attaches per-task sandbox metadata to ctx.
func WithSandboxRunInfo(ctx context.Context, info SandboxRunInfo) context.Context {
	return context.WithValue(ctx, sandboxCtxKey{}, info)
}

// SandboxRunInfoFromContext retrieves per-task sandbox metadata from ctx.
func SandboxRunInfoFromContext(ctx context.Context) (SandboxRunInfo, bool) {
	if ctx == nil {
		return SandboxRunInfo{}, false
	}
	v, ok := ctx.Value(sandboxCtxKey{}).(SandboxRunInfo)
	if !ok || v.TaskID == "" {
		return v, false
	}
	if v.RefreshScope != nil {
		if doms, cidrs, err := v.RefreshScope(); err == nil {
			v.ScopeDomains = doms
			v.ScopeCIDRs = cidrs
		}
	}
	return v, true
}

// containerWorkdir maps a panel WorkingDir under TaskDir onto /workspace inside the worker.
func containerWorkdir(taskDir, workingDir string) string {
	if strings.TrimSpace(workingDir) == "" || strings.TrimSpace(taskDir) == "" {
		return "/workspace"
	}
	rel, err := filepath.Rel(filepath.Clean(taskDir), filepath.Clean(workingDir))
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "/workspace"
	}
	return path.Clean("/workspace/" + filepath.ToSlash(rel))
}

// rewriteSandboxWorkdirCmd maps panel-side task/working dir strings in a
// model-written shell command onto their /workspace container spellings.
// The prompt names the panel run dir, but inside the worker only the
// /workspace mount exists, so `cd <panel runDir>` always failed there.
func rewriteSandboxWorkdirCmd(cmd, taskDir, workDir string) string {
	if strings.TrimSpace(taskDir) == "" {
		return cmd
	}
	if wd := strings.TrimSpace(workDir); wd != "" && wd != taskDir {
		cmd = strings.ReplaceAll(cmd, wd, containerWorkdir(taskDir, wd))
	}
	return strings.ReplaceAll(cmd, taskDir, "/workspace")
}

// sandboxCAEnvVars are the env vars proxyEnv points at the panel-side MITM CA
// cert (panel path under /app/data/traffic/_ca). That file does not exist in
// the worker container, whose only bind is the task dir at /workspace, so
// every curl/python/node HTTPS call through the proxy failed with
// "error setting certificate file" (curl 77).
var sandboxCAEnvVars = []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"}

const sandboxCAContainerPath = "/workspace/.threatx/ca-bundle.pem"

// systemCABundlePaths are the panel's system root bundles, in preference
// order. A var for tests; production reads the first that exists.
var systemCABundlePaths = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/ssl/cert.pem",
}

func systemBundleFile() (string, []byte) {
	for _, p := range systemCABundlePaths {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
			return p, b
		}
	}
	return "", nil
}

func readSystemCABundle() []byte {
	_, b := systemBundleFile()
	return b
}

// combineCABundle returns a trust bundle holding the system roots plus the
// MITM CA. Sandbox egress is a raw CONNECT tunnel via the per-task egress
// proxy — it never traverses the panel MITM — so workers verify REAL server
// certificates. Pointing their CA vars at the MITM cert alone (an earlier
// behaviour) made every real chain fail verification ("unable to get local
// issuer certificate") in python requests/urllib while `curl -k` scripts
// masked it. The union verifies both real and MITM-resigned certificates.
func combineCABundle(system, mitm []byte) []byte {
	if len(system) == 0 {
		return mitm
	}
	out := bytes.Clone(system)
	if !bytes.HasSuffix(out, []byte("\n")) {
		out = append(out, '\n')
	}
	return append(out, mitm...)
}

// rewriteSandboxCAEnv copies a trust bundle (system roots + the panel-side
// MITM CA cert named by the CA env vars) into <taskDir>/.threatx/ca-bundle.pem
// (visible in the worker at /workspace/.threatx/) and rewrites those vars to
// the container path. Any failure leaves env unchanged.
func rewriteSandboxCAEnv(taskDir string, env []string) []string {
	if strings.TrimSpace(taskDir) == "" {
		return env
	}
	src := ""
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !slices.Contains(sandboxCAEnvVars, k) || !filepath.IsAbs(v) {
			continue
		}
		if src == "" {
			src = v
		}
	}
	if src == "" {
		return env
	}
	pem, err := os.ReadFile(src)
	if err != nil || len(pem) == 0 {
		return env
	}
	destDir := filepath.Join(taskDir, ".threatx")
	if err := os.MkdirAll(destDir, 0o775); err != nil {
		return env
	}
	bundle := combineCABundle(readSystemCABundle(), pem)
	dest := filepath.Join(destDir, "ca-bundle.pem")
	if cur, err := os.ReadFile(dest); err != nil || !bytes.Equal(cur, bundle) {
		if err := os.WriteFile(dest, bundle, 0o644); err != nil {
			return env
		}
	}
	out := make([]string, len(env))
	for i, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok && v == src && slices.Contains(sandboxCAEnvVars, k) {
			kv = k + "=" + sandboxCAContainerPath
		}
		out[i] = kv
	}
	return out
}

// ExecInSandbox runs argv inside the task's worker container via the configured runner.
// In THREATX_SANDBOX=required mode it fails closed (no local fallback) and notifies
// OnUnavailable when the runner cannot be reached so the engine pauses the task.
func ExecInSandbox(ctx context.Context, argv []string, workingDir string, timeoutMS int, env []string) (sandbox.ExecResponse, error) {
	ex := activeSandboxExecutor.Load()
	if ex == nil || ex.Mode != sandbox.ModeRequired {
		return sandbox.ExecResponse{}, errors.New("sandbox executor not in required mode")
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return sandbox.ExecResponse{}, fmt.Errorf("%w: missing task sandbox context (no local fallback)", sandbox.ErrRunnerUnavailable)
	}
	if ex.Runner == nil {
		err := fmt.Errorf("%w: runner client is not configured", sandbox.ErrRunnerUnavailable)
		if ex.OnUnavailable != nil {
			ex.OnUnavailable(info.TaskID, err)
		}
		return sandbox.ExecResponse{}, err
	}
	req := sandbox.ExecRequest{
		Argv:         argv,
		Workdir:      containerWorkdir(info.TaskDir, workingDir),
		TimeoutMS:    timeoutMS,
		Env:          sandbox.FilterPanelEnv(rewriteSandboxCAEnv(info.TaskDir, env)),
		ScopeDomains: info.ScopeDomains,
		ScopeCIDRs:   info.ScopeCIDRs,
	}
	resp, err := ex.Runner.Exec(ctx, info.TaskID, req)
	if err != nil && ctx.Err() == nil && sandbox.IsUnavailable(err) && ex.OnUnavailable != nil {
		ex.OnUnavailable(info.TaskID, err)
	}
	return resp, err
}

// sandboxBashTool wraps the SDK Bash tool so all Bash invocations route through
// threatx-runner when THREATX_SANDBOX=required (CONTRACT.md §§3, 6).
type sandboxBashTool struct {
	actool.CoreTool
}

func (t *sandboxBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if !SandboxRequired() {
		return t.CoreTool.Call(ctx, input, tc)
	}
	var in struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid Bash arguments: %v", err)), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	workDir := ""
	var env []string
	if tc != nil {
		workDir = tc.WorkingDir
		env = tc.Env
	}
	if info, ok := SandboxRunInfoFromContext(ctx); ok {
		in.Command = rewriteSandboxWorkdirCmd(in.Command, info.TaskDir, workDir)
	}
	resp, err := ExecInSandbox(ctx, []string{"bash", "-c", in.Command}, workDir, in.TimeoutMS, env)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: sandbox execution failed (THREATX_SANDBOX=required, no local fallback): %v", err)), nil
	}
	return formatSandboxExecResult(resp, tc), nil
}

func formatSandboxExecResult(resp sandbox.ExecResponse, tc *actool.ToolContext) actool.Result {
	var b strings.Builder
	if resp.Stdout != "" {
		b.WriteString(resp.Stdout)
	}
	if resp.Stderr != "" {
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteByte('\n')
		}
		b.WriteString(resp.Stderr)
	}
	if resp.Truncated {
		b.WriteString("\n[output truncated at 1 MiB]")
	}
	out := b.String()
	if tc != nil {
		out = actool.Capture(tc, out)
	}
	if resp.TimedOut {
		return actool.Errorf(fmt.Sprintf("%s\n\n[command timed out (exit code %d)]", out, resp.ExitCode))
	}
	if resp.ExitCode != 0 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, resp.ExitCode))
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out)
}

// sandboxScopeDialContext wraps baseDial so every TCP connection made by panel
// WebFetch in THREATX_SANDBOX=required mode validates and pins the target IP via
// the task's sandbox.EgressPolicy (blocking non-scope IPs, IMDS, loopback,
// RFC1918, and IPv6 across all hops and redirects). proxyAddrs (the capture or
// egress proxy) are dialed straight through: the proxy itself is not a task
// target, and its loopback address would otherwise be denied by the default
// policy, which breaks proxied WebFetch runs.
func sandboxScopeDialContext(policy *sandbox.EgressPolicy, baseDial func(ctx context.Context, network, addr string) (net.Conn, error), proxyAddrs ...string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	proxy := map[string]bool{}
	for _, a := range proxyAddrs {
		if a == "" {
			continue
		}
		proxy[a] = true
		if u, err := url.Parse(a); err == nil && u.Host != "" {
			proxy[u.Host] = true
		}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if proxy[addr] {
			if baseDial != nil {
				return baseDial(ctx, network, addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("sandbox WebFetch blocked invalid target %q: %w", addr, err)
		}
		if reason, bad := probe.KnownBadProbeHost(host); bad {
			return nil, fmt.Errorf("sandbox WebFetch blocked %s (%s); use dead_host action=mark to skip", host, reason)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("sandbox WebFetch blocked invalid port %q", portStr)
		}
		pinnedIP, err := policy.ResolveAndCheck(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("sandbox WebFetch blocked: %w", err)
		}
		pinnedAddr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port))
		if baseDial != nil {
			return baseDial(ctx, network, pinnedAddr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, pinnedAddr)
	}
}

// sandboxScopeWebFetchTool gates WebFetch inputs against the task's
// sandbox.EgressPolicy before Norma issues any HTTP request.
type sandboxScopeWebFetchTool struct {
	actool.CoreTool
	policy *sandbox.EgressPolicy
}

func (t *sandboxScopeWebFetchTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if SandboxRequired() {
		var in struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: invalid WebFetch arguments: %v", err)), nil
		}
		if t.policy == nil {
			return actool.Errorf("Error: sandbox WebFetch blocked: missing task egress policy"), nil
		}
		if err := t.policy.CheckURL(ctx, in.URL); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: sandbox WebFetch blocked: %v", err)), nil
		}
	}
	return t.CoreTool.Call(ctx, input, tc)
}
