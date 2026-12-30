package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/sandbox"
)

// TestSandboxWebFetchBlocksNonScopeIP verifies that in THREATX_SANDBOX=required
// mode WebFetch blocks requests to non-scope IPs (IMDS, arbitrary public IP,
// and un-scoped loopback servers) while allowing explicitly scoped targets.
func TestSandboxWebFetchBlocksNonScopeIP(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("LOCAL_CANARY_BODY"))
	}))
	t.Cleanup(srv.Close)

	host, _, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	// Empty-scope task: IMDS, 1.1.1.1, and local loopback server must ALL be blocked.
	ctxUnscoped := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-block",
		ScopeDomains: []string{"allowed.example.com"},
	})
	tools := withWebFetch(ctxUnscoped, nil, "", "")
	wf := tools[len(tools)-1]

	for _, target := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://1.1.1.1/",
		srv.URL + "/secret",
	} {
		raw, _ := json.Marshal(map[string]any{"url": target})
		res, callErr := wf.Call(ctxUnscoped, raw, &actool.ToolContext{})
		if callErr != nil {
			t.Fatalf("WebFetch(%s) unexpected error: %v", target, callErr)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "sandbox WebFetch blocked") {
			t.Fatalf("WebFetch(%s) should have been blocked, got isError=%v text=%q", target, res.IsError, res.Flatten())
		}
	}

	// Explicitly scoped to srv's IP/32: allowed.
	ctxScoped := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "wf-allow",
		ScopeCIDRs: []string{host + "/32"},
	})
	toolsAllowed := withWebFetch(ctxScoped, nil, "", "")
	wfAllowed := toolsAllowed[len(toolsAllowed)-1]
	rawOK, _ := json.Marshal(map[string]any{"url": srv.URL + "/ok"})
	resOK, err := wfAllowed.Call(ctxScoped, rawOK, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("scoped WebFetch error: %v", err)
	}
	if resOK.IsError || !strings.Contains(resOK.Flatten(), "LOCAL_CANARY_BODY") {
		t.Fatalf("expected scoped WebFetch to succeed, got isError=%v text=%q", resOK.IsError, resOK.Flatten())
	}
}

// TestRewriteSandboxCAEnv verifies the panel-side MITM CA path injected by
// proxyEnv is rewritten to a copy inside the task dir (mounted at /workspace
// in the worker), where the panel path does not exist.
func TestRewriteSandboxCAEnv(t *testing.T) {
	pem := []byte("-----BEGIN CERTIFICATE-----\nfake-ca\n-----END CERTIFICATE-----\n")
	src := filepath.Join(t.TempDir(), "mitmproxy-ca-cert.pem")
	if err := os.WriteFile(src, pem, 0o644); err != nil {
		t.Fatal(err)
	}
	// Deterministic system bundle fixture (no trailing newline on purpose).
	sysBundle := []byte("-----BEGIN CERTIFICATE-----\nsystem-root\n-----END CERTIFICATE-----")
	sysPath := filepath.Join(t.TempDir(), "ca-certificates.crt")
	if err := os.WriteFile(sysPath, sysBundle, 0o644); err != nil {
		t.Fatal(err)
	}
	savedPaths := systemCABundlePaths
	systemCABundlePaths = []string{sysPath}
	t.Cleanup(func() { systemCABundlePaths = savedPaths })
	taskDir := t.TempDir()
	env := []string{
		"CURL_CA_BUNDLE=" + src,
		"SSL_CERT_FILE=" + src,
		"REQUESTS_CA_BUNDLE=/nonexistent/other.pem",
		"FOO=bar",
	}
	out := rewriteSandboxCAEnv(taskDir, env)
	want := map[string]string{
		"CURL_CA_BUNDLE":     sandboxCAContainerPath,
		"SSL_CERT_FILE":      sandboxCAContainerPath,
		"REQUESTS_CA_BUNDLE": "/nonexistent/other.pem",
		"FOO":                "bar",
	}
	got := map[string]string{}
	for _, kv := range out {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	copied, err := os.ReadFile(filepath.Join(taskDir, ".threatx", "ca-bundle.pem"))
	wantBundle := append(append(bytes.Clone(sysBundle), '\n'), pem...)
	if err != nil || !bytes.Equal(copied, wantBundle) {
		t.Fatalf("copied CA bundle = %q err=%v, want system roots + MITM cert %q", copied, err, wantBundle)
	}
	if got := combineCABundle(nil, pem); !bytes.Equal(got, pem) {
		t.Fatalf("combineCABundle(nil, pem) = %q, want pem unchanged", got)
	}
	// Missing source file: env unchanged.
	didNotChange := rewriteSandboxCAEnv(taskDir, []string{"CURL_CA_BUNDLE=/nope/missing.pem"})
	if didNotChange[0] != "CURL_CA_BUNDLE=/nope/missing.pem" {
		t.Fatalf("missing-source env mutated: %v", didNotChange)
	}
	// No task dir: env unchanged.
	if rewriteSandboxCAEnv("", env)[0] != env[0] {
		t.Fatal("empty taskDir mutated env")
	}
}

// TestRewriteSandboxWorkdirCmd verifies model shell commands naming the
// panel run dir (injected by the prompt) are rewritten to the /workspace
// spelling that exists inside the worker container.
func TestRewriteSandboxWorkdirCmd(t *testing.T) {
	taskDir, runDir := "/app/data/tasks/19", "/app/data/tasks/19/i586"
	cases := []struct{ cmd, want string }{
		{"cd " + runDir + " && ls", "cd /workspace/i586 && ls"},
		{"cp " + runDir + "/a.py " + taskDir + "/b.py", "cp /workspace/i586/a.py /workspace/b.py"},
		{"pwd && ls -la", "pwd && ls -la"},
	}
	for _, c := range cases {
		if got := rewriteSandboxWorkdirCmd(c.cmd, taskDir, runDir); got != c.want {
			t.Errorf("rewrite(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}
	if got := rewriteSandboxWorkdirCmd("cd "+runDir, "", runDir); got != "cd "+runDir {
		t.Errorf("empty taskDir mutated cmd: %q", got)
	}
}
