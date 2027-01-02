package sandbox

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEgressProxyPlainHTTPForwardsThroughUpstream(t *testing.T) {
	var gotURL, gotHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL, gotHost = r.URL.String(), r.Host
		w.Header().Set("X-From-Upstream", "yes")
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()
	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := NewEgressPolicy("t1", []string{"target.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	ep := NewEgressProxy(policy)
	ep.UpstreamProxy = upURL
	front := httptest.NewServer(ep)
	defer front.Close()
	frontURL, _ := url.Parse(front.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(frontURL)}}
	resp, err := client.Get("http://target.test/path?q=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "upstream-ok" || resp.Header.Get("X-From-Upstream") != "yes" {
		t.Fatalf("response body=%q headers=%v", body, resp.Header)
	}
	if gotHost != "target.test" || gotURL != "http://target.test/path?q=1" {
		t.Fatalf("upstream saw host=%q url=%q", gotHost, gotURL)
	}

	denied, err := NewEgressPolicy("t1", []string{"allowed.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	denied.Resolver = policy.Resolver
	ep2 := NewEgressProxy(denied)
	ep2.UpstreamProxy = upURL
	front2 := httptest.NewServer(ep2)
	defer front2.Close()
	front2URL, _ := url.Parse(front2.URL)
	client2 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(front2URL)}}
	resp2, err := client2.Get("http://target.test/path")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope status = %d", resp2.StatusCode)
	}
}

func TestWorkerCAConfigBindsUnionBundle(t *testing.T) {
	root := t.TempDir()
	localCA := filepath.Join(root, "local-ca")
	hostCA := filepath.Join(root, "host-ca")
	if err := os.MkdirAll(localCA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hostCA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localCA, "ca-bundle.pem"), []byte("bundle"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostCA, "ca-bundle.pem"), []byte("bundle"), 0o644); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(root, "missing.sock")
	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     filepath.Join(root, "tasks"),
		HostWorkspaceRoot: filepath.Join(root, "host-tasks"),
		CACertRoot:        localCA,
		HostCACertRoot:    hostCA,
	})
	bind, env := b.workerCAConfig(context.Background())
	wantBind := filepath.Join(hostCA, "ca-bundle.pem") + ":" + workerCAContainerFile + ":ro"
	if bind != wantBind {
		t.Fatalf("bind = %q, want %q", bind, wantBind)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{"SSL_CERT_FILE=" + workerCAContainerFile, "REQUESTS_CA_BUNDLE=" + workerCAContainerFile, "NODE_EXTRA_CA_CERTS=" + workerCAContainerFile} {
		if !strings.Contains(joined, want) {
			t.Fatalf("env missing %s: %v", want, env)
		}
	}
	binds := b.workerBinds(context.Background(), "t1")
	if len(binds) != 2 || binds[1] != wantBind {
		t.Fatalf("worker binds = %v", binds)
	}

	if err := os.Remove(filepath.Join(localCA, "ca-bundle.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localCA, "mitmproxy-ca-cert.pem"), []byte("cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostCA, "mitmproxy-ca-cert.pem"), []byte("cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	bind, _ = b.workerCAConfig(context.Background())
	if !strings.HasSuffix(bind, "/mitmproxy-ca-cert.pem:"+workerCAContainerFile+":ro") {
		t.Fatalf("fallback bind = %q", bind)
	}

	noCA := NewDockerBackend(DockerConfig{SocketPath: sock, CACertRoot: filepath.Join(root, "empty"), HostCACertRoot: hostCA})
	if bind, env := noCA.workerCAConfig(context.Background()); bind != "" || len(env) != 0 {
		t.Fatalf("missing CA returned bind=%q env=%v", bind, env)
	}
}
