package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// shortDockerSock returns a unix-socket path short enough for macOS's 104-byte
// sockaddr_un limit even under long subtest temp dirs.
func shortDockerSock(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "as")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}

func TestValidateEnvRejectsForbiddenPatternsAndOversizedValues(t *testing.T) {
	forbidden := []string{
		"THREATX_PG_DSN", "THREATX_RUNNER_TOKEN", "threatx_secret",
		"OPENAI_API_KEY", "JWT_KEY", "AUTH_TOKEN", "DB_PASSWORD", "CLIENT_SECRET",
		"PGHOST", "PGPASSWORD", "PGUSER",
		"AWS_ACCESS_KEY_ID", "GCP_PROJECT", "AZURE_CLIENT_ID",
	}
	for _, name := range forbidden {
		if err := ValidateEnv(map[string]string{name: "val"}); !errors.Is(err, ErrBadRequest) {
			t.Errorf("ValidateEnv(%q) = %v, want ErrBadRequest", name, err)
		}
	}
	if err := ValidateEnv(map[string]string{"FOO": strings.Repeat("a", MaxEnvValueBytes+1)}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("oversized env value error = %v, want ErrBadRequest", err)
	}
	if err := ValidateEnv(map[string]string{"FOO": "bar", "HTTP_USER_AGENT": "ok"}); err != nil {
		t.Fatalf("valid env rejected: %v", err)
	}
}

type fakeBackend struct {
	mu          sync.Mutex
	pingErr     error
	workers     map[string]bool
	killed      []string
	deleted     []string
	lastExecReq ExecRequest
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{workers: map[string]bool{}}
}

func (f *fakeBackend) Ping(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pingErr
}
func (f *fakeBackend) Recover(context.Context) (int, error) { return 0, nil }
func (f *fakeBackend) WorkerCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.workers)
}
func (f *fakeBackend) Exec(_ context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pingErr != nil {
		return ExecResponse{}, fmt.Errorf("%w: %v", ErrDockerUnavailable, f.pingErr)
	}
	f.workers[taskID] = true
	f.lastExecReq = req
	return ExecResponse{ExitCode: 0, Stdout: "ran:" + strings.Join(req.Argv, " "), DurationMS: 5}, nil
}
func (f *fakeBackend) Kill(_ context.Context, taskID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.workers[taskID] {
		return fmt.Errorf("%w: %s", ErrNotFound, taskID)
	}
	f.killed = append(f.killed, taskID)
	return nil
}
func (f *fakeBackend) Delete(_ context.Context, taskID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.workers[taskID] {
		return fmt.Errorf("%w: %s", ErrNotFound, taskID)
	}
	delete(f.workers, taskID)
	f.deleted = append(f.deleted, taskID)
	return nil
}

func TestRunnerHTTPAuthAndEndpoints(t *testing.T) {
	fb := newFakeBackend()
	rs, err := NewRunnerServer("super-runner-tok", "test-v1", fb)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()

	// Missing / wrong token -> 401 on EVERY route including /v1/health.
	badClient := NewClient(srv.URL, "wrong")
	if _, err := badClient.Health(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("health with wrong token: %v, want ErrUnauthorized", err)
	}
	noTokClient := NewClient(srv.URL, "")
	if _, err := noTokClient.Health(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("health without token: %v, want ErrUnauthorized", err)
	}

	cl := NewClient(srv.URL, "super-runner-tok")
	h, err := cl.Health(context.Background())
	if err != nil || !h.OK || !h.Docker || h.Version != "test-v1" || h.Workers != 0 {
		t.Fatalf("health = %+v err=%v", h, err)
	}

	// Forbidden env -> 400 (not silent drop).
	if _, err := cl.Exec(context.Background(), "42", ExecRequest{
		Argv: []string{"id"},
		Env:  map[string]string{"AWS_SECRET_ACCESS_KEY": "nope"},
	}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("forbidden env err = %v, want ErrBadRequest", err)
	}

	// Valid exec -> 200.
	res, err := cl.Exec(context.Background(), "42", ExecRequest{
		Argv: []string{"bash", "-c", "id"},
		Env:  map[string]string{"FOO": "bar"},
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "bash -c id") {
		t.Fatalf("exec = %+v err=%v", res, err)
	}

	// Kill unknown task -> 404; known task -> 200.
	if _, err := cl.Kill(context.Background(), "999"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("kill unknown = %v, want ErrNotFound", err)
	}
	if kr, err := cl.Kill(context.Background(), "42"); err != nil || !kr.Killed {
		t.Fatalf("kill 42 = %+v err=%v", kr, err)
	}

	// Delete known task -> 200; second delete -> 404.
	if dr, err := cl.Delete(context.Background(), "42"); err != nil || !dr.Deleted {
		t.Fatalf("delete 42 = %+v err=%v", dr, err)
	}
	if _, err := cl.Delete(context.Background(), "42"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete 42 again = %v, want ErrNotFound", err)
	}

	// Docker unreachable -> 409.
	fb.mu.Lock()
	fb.pingErr = errors.New("socket closed")
	fb.mu.Unlock()
	if _, err := cl.Health(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("health when docker down = %v, want ErrDockerUnavailable (409)", err)
	}
}

func TestEgressPolicyAndProxyAllowDenyAndDNSPinning(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	var stdoutBuf bytes.Buffer
	logger := NewEgressLogger("task-7", logFile, &stdoutBuf)
	defer logger.Close()

	// Target backend on local loopback (explicitly allowlisted via CIDR ONLY for the positive test).
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-allowed-target")
	}))
	defer targetSrv.Close()
	tu, _ := url.Parse(targetSrv.URL)
	_, portStr, _ := net.SplitHostPort(tu.Host)

	// Policy 1: domain allowlist only (no private CIDRs) — verifies metadata/RFC1918/IPv6/rebind denial.
	polStrict, err := NewEgressPolicy("task-7", []string{"allowed.example"}, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	polStrict.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "rebind.allowed.example":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		case "ipv6.allowed.example":
			return []netip.Addr{netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")}, nil
		case "ok.allowed.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	deniedHosts := []string{
		"169.254.169.254",
		"fd00:ec2::254",
		"168.63.129.16",
		"100.100.100.200",
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"evil.example",
		"rebind.allowed.example", // DNS rebinding to IMDS denied!
		"ipv6.allowed.example",   // IPv6 denied unless in THREATX_SCOPE_CIDRS!
	}
	for _, h := range deniedHosts {
		if _, err := polStrict.ResolveAndCheck(context.Background(), h); err == nil {
			t.Errorf("host %q was unexpectedly allowed", h)
		}
	}
	if ip, err := polStrict.ResolveAndCheck(context.Background(), "ok.allowed.example"); err != nil || ip.String() != "93.184.216.34" {
		t.Fatalf("ok.allowed.example = %v %v, want 93.184.216.34", ip, err)
	}

	// Policy 2: explicit CIDR 127.0.0.1/32 for live HTTP proxy & SOCKS5 proxy tests.
	polLive, err := NewEgressPolicy("task-7", []string{"target.test"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	polLive.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "app.target.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}

	ep := NewEgressProxy(polLive)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	go func() { _ = ep.httpServer.Serve(httpLn) }()

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() { _ = ep.ServeSOCKS5(ctx, socksLn) }()

	proxyURL, _ := url.Parse("http://" + httpLn.Addr().String())
	httpCl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// Allowed HTTP request through proxy.
	resp, err := httpCl.Get("http://app.target.test:" + portStr + "/")
	if err != nil {
		t.Fatalf("allowed HTTP via proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello-allowed-target" {
		t.Fatalf("HTTP proxy response = %d %q", resp.StatusCode, body)
	}

	// Denied metadata endpoint through HTTP proxy -> 403.
	resp2, err := httpCl.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		t.Fatalf("denied metadata HTTP call err: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("metadata HTTP status = %d, want 403", resp2.StatusCode)
	}

	// SOCKS5 denied metadata endpoint -> reply 0x02 (not allowed by ruleset).
	sc, err := net.DialTimeout("tcp", socksLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(sc, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("socks5 greet = %x err=%v", greet, err)
	}
	// CONNECT 169.254.169.254:80
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00, 0x01, 169, 254, 169, 254, 0, 80})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(sc, rep); err != nil || rep[1] != 0x02 {
		t.Fatalf("socks5 metadata reply = %x err=%v, want rep=0x02 (denied)", rep, err)
	}

	// Verify egress.jsonl recorded both allow and deny JSON lines.
	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawLog), `"decision":"allow"`) || !strings.Contains(string(rawLog), `"decision":"deny"`) {
		t.Fatalf("egress.jsonl missing allow/deny records:\n%s", rawLog)
	}
}

func TestDemuxDockerStreamCapsAt1MiB(t *testing.T) {
	var raw bytes.Buffer
	writeFrame := func(stream byte, data []byte) {
		hdr := make([]byte, 8)
		hdr[0] = stream
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(data)))
		raw.Write(hdr)
		raw.Write(data)
	}
	writeFrame(1, bytes.Repeat([]byte("A"), MaxOutputBytes+128))
	writeFrame(2, []byte("err-line"))
	out, errOut, trunc, err := demuxDockerStream(&raw, MaxOutputBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !trunc || len(out) != MaxOutputBytes || errOut != "err-line" {
		t.Fatalf("demux: len(out)=%d err=%q trunc=%v", len(out), errOut, trunc)
	}
}

func TestComposeSandboxConfigBoundary(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not available")
	}
	cmd := exec.Command("docker", "compose", "-f", "../docker-compose.yml", "-f", "../docker-compose.sandbox.yml", "config", "--format", "json")
	cmd.Env = append(os.Environ(), "POSTGRES_PASSWORD=test", "THREATX_RUNNER_TOKEN=testtoken")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose config failed: %v\n%s", err, out)
	}
	var cfg struct {
		Networks map[string]struct {
			Internal bool `json:"internal"`
		} `json:"networks"`
		Services map[string]struct {
			Networks    map[string]any    `json:"networks"`
			Volumes     []map[string]any  `json:"volumes"`
			Environment map[string]string `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("unmarshal compose json: %v", err)
	}
	rn, ok := cfg.Networks["runner-net"]
	if !ok || !rn.Internal {
		t.Fatalf("runner-net must be internal: true, got %+v", cfg.Networks)
	}
	threatxSvc := cfg.Services["threatx"]
	runnerSvc := cfg.Services["threatx-runner"]
	for _, v := range threatxSvc.Volumes {
		if src, _ := v["source"].(string); strings.Contains(src, "docker.sock") {
			t.Fatalf("panel threatx service must NEVER mount docker.sock: %+v", v)
		}
	}
	if threatxSvc.Environment["THREATX_SANDBOX"] != "required" {
		t.Fatalf("threatx THREATX_SANDBOX = %q, want required", threatxSvc.Environment["THREATX_SANDBOX"])
	}
	hasSock := false
	for _, v := range runnerSvc.Volumes {
		if src, _ := v["source"].(string); src == "/var/run/docker.sock" {
			hasSock = true
		}
	}
	if !hasSock {
		t.Fatalf("threatx-runner must mount /var/run/docker.sock, got %+v", runnerSvc.Volumes)
	}
	if _, hasRunnerNet := runnerSvc.Networks["runner-net"]; len(runnerSvc.Networks) != 1 || !hasRunnerNet {
		t.Fatalf("threatx-runner must attach ONLY to runner-net, got %+v", runnerSvc.Networks)
	}
}

// TestDockerBackendRejectsUnsafeExistingNetwork verifies ensureNetwork fails
// closed if a pre-existing threatx-task-<id> network is not internal=true or
// lacks runner-owned labels.
func TestDockerBackendRejectsUnsafeExistingNetwork(t *testing.T) {
	cases := []struct {
		name     string
		internal bool
		labels   map[string]string
		wantErr  bool
	}{
		{
			name:     "non_internal_rejected",
			internal: false,
			labels:   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1"},
			wantErr:  true,
		},
		{
			name:     "missing_runner_labels_rejected",
			internal: true,
			labels:   map[string]string{},
			wantErr:  true,
		},
		{
			name:     "wrong_task_label_rejected",
			internal: true,
			labels:   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "other"},
			wantErr:  true,
		},
		{
			name:     "valid_internal_runner_network_accepted",
			internal: true,
			labels:   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1"},
			wantErr:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sock := shortDockerSock(t)
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/") {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"Name":     "threatx-task-t1",
						"Internal": tc.internal,
						"Labels":   tc.labels,
					})
					return
				}
				w.WriteHeader(http.StatusNotFound)
			})}
			go func() { _ = srv.Serve(ln) }()
			t.Cleanup(func() {
				_ = srv.Close()
				_ = ln.Close()
			})

			b := NewDockerBackend(DockerConfig{SocketPath: sock})
			err = b.ensureNetwork(context.Background(), "threatx-task-t1", true, "t1")
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil error for %s, got %v", tc.name, err)
			}
		})
	}
}

// TestDockerBackendRecreatesDeadWorker verifies that if startContainer fails
// on a cached dead worker container, ensureTask removes it and creates a fresh
// worker container rather than returning the stale ID.
func TestDockerBackendRecreatesDeadWorker(t *testing.T) {
	sock := shortDockerSock(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var workerCreates atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/threatx-task-"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Internal": true,
				"Labels":   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "tdead"},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
		case r.Method == http.MethodPost && p == "/containers/dead-worker/start":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("no such container"))
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && p == "/containers/create":
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "threatx-worker-") {
				n := workerCreates.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("fresh-worker-%d", n)})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	ws := t.TempDir()
	au := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
		AuditRoot:         au,
		HostAuditRoot:     au,
	})
	b.tasks["tdead"] = &taskContainers{
		taskID:    "tdead",
		workerID:  "dead-worker",
		proxyID:   "live-proxy",
		netName:   "threatx-task-tdead",
		scopeHash: scopeFingerprint(nil, nil),
	}

	tc, err := b.ensureTask(context.Background(), "tdead", nil, nil)
	if err != nil {
		t.Fatalf("ensureTask failed: %v", err)
	}
	if tc.workerID != "fresh-worker-1" {
		t.Fatalf("expected recreated worker ID fresh-worker-1, got %q", tc.workerID)
	}
	if workerCreates.Load() != 1 {
		t.Fatalf("expected 1 worker create call, got %d", workerCreates.Load())
	}
}

// The worker bind list carries the task dir always and the skills dir
// read-only only when the runner resolved a host source for it (explicit
// absolute HostSkillsRoot here; the mount-inspection path needs Docker).
func TestWorkerBindsIncludeSkillsOnlyWhenResolved(t *testing.T) {
	ws := t.TempDir()
	deadSock := shortDockerSock(t)
	withSkills := NewDockerBackend(DockerConfig{
		SocketPath:        deadSock,
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
		SkillsRoot:        "/app/skills",
		HostSkillsRoot:    "/host/skills",
	})
	binds := withSkills.workerBinds(context.Background(), "t1")
	want := []string{filepath.Join(ws, "t1") + ":/workspace:rw", "/host/skills:/app/skills:ro"}
	if len(binds) != len(want) {
		t.Fatalf("binds = %v, want %v", binds, want)
	}
	for i := range want {
		if binds[i] != want[i] {
			t.Errorf("binds[%d] = %q, want %q", i, binds[i], want[i])
		}
	}

	withoutSkills := NewDockerBackend(DockerConfig{
		SocketPath:        deadSock,
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
	})
	binds = withoutSkills.workerBinds(context.Background(), "t1")
	if len(binds) != 1 || binds[0] != filepath.Join(ws, "t1")+":/workspace:rw" {
		t.Fatalf("binds without skills source = %v, want workspace only", binds)
	}

	withWordlists := NewDockerBackend(DockerConfig{
		SocketPath:        deadSock,
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
		WordlistsRoot:     "/usr/share/wordlists",
		HostWordlistsRoot: "/host/wordlists",
	})
	binds = withWordlists.workerBinds(context.Background(), "t1")
	wantWordlists := filepath.Join(ws, "t1") + ":/workspace:rw"
	if len(binds) != 2 || binds[0] != wantWordlists || binds[1] != "/host/wordlists:/usr/share/wordlists:ro" {
		t.Fatalf("binds with wordlists = %v", binds)
	}
}

// Concurrent first Execs for one task (workers claiming in the same
// second) must create the proxy and worker exactly once: without the
// per-task ensure lock they interleave remove/create on the same names.
func TestEnsureTaskConcurrentCreatesOnce(t *testing.T) {
	sock := shortDockerSock(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var proxyCreates, workerCreates atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/threatx-task-"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Internal": true,
				"Labels":   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "tconc"},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && p == "/containers/create":
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "threatx-worker-") {
				workerCreates.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-conc-1"})
				return
			}
			proxyCreates.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-conc-1"})
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	ws := t.TempDir()
	au := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
		AuditRoot:         au,
		HostAuditRoot:     au,
	})

	const n = 8
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := b.ensureTask(context.Background(), "tconc", nil, nil)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ensureTask: %v", err)
		}
	}
	if got := proxyCreates.Load(); got != 1 {
		t.Fatalf("proxy creates = %d, want exactly 1", got)
	}
	if got := workerCreates.Load(); got != 1 {
		t.Fatalf("worker creates = %d, want exactly 1", got)
	}
}
