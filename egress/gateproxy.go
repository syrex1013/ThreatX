package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// EgressDialFunc opens a TCP connection to addr. Callers pass a scope-gated
// dialer so every destination (and the preflight check for proxied requests) is
// authorized by the target gate and sandbox egress policy.
type EgressDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// StoredRoutePlan is the persistent JSON form of a TaskRoutePlan. It includes
// proxy/jump credentials; never return it directly to an API or model — use
// TaskRoutePlan.Redacted() instead.
type StoredRoutePlan struct {
	Mode      string       `json:"mode"`
	Proxies   []ProxyEntry `json:"proxies,omitempty"`
	JumpHosts []JumpHost   `json:"jump_hosts,omitempty"`
}

type storedProxy struct {
	ID       string `json:"id"`
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}
type storedJump struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user,omitempty"`
	Identity string `json:"identity_file,omitempty"`
	Password string `json:"password,omitempty"`
}

// MarshalStored serializes a plan for task_egress_routes persistence.
func (p *TaskRoutePlan) MarshalStored() ([]byte, error) {
	if p == nil {
		return nil, errors.New("egress: nil route plan")
	}
	st := struct {
		Mode      string        `json:"mode"`
		Proxies   []storedProxy `json:"proxies,omitempty"`
		JumpHosts []storedJump  `json:"jump_hosts,omitempty"`
	}{Mode: p.Mode}
	for _, e := range p.Pool {
		st.Proxies = append(st.Proxies, storedProxy{e.ID, e.Scheme, e.Host, e.Port, e.Username, e.Password})
	}
	for _, j := range p.JumpHosts {
		st.JumpHosts = append(st.JumpHosts, storedJump{j.Host, j.Port, j.User, j.Identity, j.Password})
	}
	return json.Marshal(st)
}

// UnmarshalStored loads a persisted plan and validates it. Invalid or empty
// plans return nil so callers can fall back to direct routing.
func UnmarshalStored(taskID int64, raw []byte) (*TaskRoutePlan, error) {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "{}" {
		return nil, nil
	}
	var st struct {
		Mode      string        `json:"mode"`
		Proxies   []storedProxy `json:"proxies"`
		JumpHosts []storedJump  `json:"jump_hosts"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("egress: stored route plan: %w", err)
	}
	plan := &TaskRoutePlan{TaskID: taskID, ScopeTaskID: taskID, Mode: st.Mode}
	for _, p := range st.Proxies {
		pe := ProxyEntry{ID: p.ID, Scheme: p.Scheme, Host: p.Host, Port: p.Port, Username: p.Username, Password: p.Password, Healthy: true}
		plan.Pool = append(plan.Pool, pe)
	}
	for _, j := range st.JumpHosts {
		plan.JumpHosts = append(plan.JumpHosts, JumpHost{Host: j.Host, Port: j.Port, User: j.User, Identity: j.Identity, Password: j.Password})
	}
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	return plan, nil
}

// MarshalJSON keeps ProxyEntry/JumpHost password fields out of generic JSON
// encoding. Persistence uses MarshalStored.
func (p ProxyEntry) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID       string `json:"id"`
		Scheme   string `json:"scheme"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username,omitempty"`
		Healthy  bool   `json:"healthy"`
		Failures int    `json:"failures"`
	}{p.ID, p.Scheme, p.Host, p.Port, p.Username, p.Healthy, p.Failures})
}

// GateProxy is a loopback HTTP proxy that routes every connection through the
// task's egress plan (proxy pool and/or SSH jump chain) after enforcing the
// caller's scope-gated dialer. It supports plain HTTP forwarding and CONNECT
// tunnels (end-to-end TLS is preserved so curl_cffi keeps its TLS fingerprint).
type GateProxy struct {
	ln    net.Listener
	srv   *http.Server
	url   string
	gate  EgressDialFunc
	route *TaskRoutePlan
	rrMu  sync.Mutex
}

// StartGateProxy binds 127.0.0.1:0 and serves until Close. route may be nil
// (direct connections through gate).
func StartGateProxy(ctx context.Context, gate EgressDialFunc, route *TaskRoutePlan) (*GateProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	gp := &GateProxy{ln: ln, url: "http://" + ln.Addr().String(), gate: gate, route: route}
	mux := http.NewServeMux()
	mux.HandleFunc("/", gp.serveHTTP)
	// Go's ServeMux never dispatches CONNECT requests (request-target
	// "host:port" parses to an empty path), so a "/" handler never sees them
	// and curl_cffi's proxy tunnel fails with "CONNECT tunnel failed, response
	// 404". Intercept CONNECT at the server handler before the mux so the
	// tunnel reaches serveConnect. Forwarded (non-CONNECT) requests fall
	// through to the mux.
	gp.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				gp.serveConnect(w, r)
				return
			}
			gp.serveHTTP(w, r)
		}),
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() { _ = gp.srv.Serve(ln) }()
	return gp, nil
}

// URL is the loopback proxy URL (no credentials).
func (g *GateProxy) URL() string { return g.url }

// DialContext connects to addr directly through the proxy route. Raw-wire
// probes use it to tunnel without an HTTP client; the destination is still
// authorized by the target gate before any proxy or jump host is dialed.
func (g *GateProxy) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "" && network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("egress: unsupported network %q", network)
	}
	return g.dialTarget(ctx, addr)
}

// Close shuts the proxy down.
func (g *GateProxy) Close() error {
	if g == nil || g.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return g.srv.Shutdown(ctx)
}

func (g *GateProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	g.serveForward(w, r)
}

func (g *GateProxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	conn, err := g.dialTarget(r.Context(), r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		conn.Close()
		return
	}
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	go tunnel(client, rw.Reader, conn)
}

func tunnel(client net.Conn, clientReader *bufio.Reader, upstream net.Conn) {
	defer client.Close()
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		close(done)
	}()
	_, _ = io.Copy(client, upstream)
	<-done
}

func (g *GateProxy) serveForward(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "absolute URL required", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	for k, vs := range r.Header {
		if strings.EqualFold(k, "Proxy-Connection") || strings.EqualFold(k, "Proxy-Authorization") {
			continue
		}
		for _, v := range vs {
			outReq.Header.Add(k, v)
		}
	}
	// Route the HTTP request through the same dial path as CONNECT. A fresh
	// single-use transport lets http.Transport manage chunked/encoded responses.
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return g.dialTarget(ctx, addr)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 16<<20))
}

// dialTarget authorizes target via gate then connects through the route:
// direct (gate conn), proxy chain, SSH jump chain, or proxy→jump→target.
func (g *GateProxy) dialTarget(ctx context.Context, target string) (net.Conn, error) {
	plan := g.route
	if plan != nil {
		plan.mu.Lock()
		mode := plan.Mode
		plan.mu.Unlock()
		if len(plan.JumpHosts) == 0 && len(plan.Pool) == 0 {
			if mode == "direct" || mode == "" {
				plan = nil
			} else {
				return nil, errors.New("egress: route plan has no proxy or jump host")
			}
		}
	}
	if plan == nil {
		if g.gate == nil {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", target)
		}
		return g.gate(ctx, "tcp", target)
	}
	// Authorize the destination through the target gate/sandbox policy before
	// opening the tunnel through out-of-process infrastructure (proxy/SSH).
	// The gate dial is closed immediately; proxied traffic itself resolves the
	// destination at the proxy/jump host.
	if g.gate != nil {
		probe, err := g.gate(ctx, "tcp", target)
		if err != nil {
			return nil, err
		}
		_ = probe.Close()
	}
	entry := plan.Pick()
	if len(plan.Pool) > 0 && entry == nil {
		return nil, errors.New("egress: all proxies in the task pool are unhealthy")
	}
	if entry == nil && len(plan.JumpHosts) == 0 {
		return nil, errors.New("egress: route plan has no proxy or jump host")
	}
	var firstHop net.Conn
	var err error
	if len(plan.JumpHosts) > 0 {
		firstHop, err = g.dialJumpChain(ctx, plan, entry, target)
	} else {
		firstHop, err = dialViaProxy(ctx, entry, target)
	}
	if err != nil {
		if entry != nil {
			plan.Report(entry.ID, false)
		}
		return nil, err
	}
	if entry != nil {
		plan.Report(entry.ID, true)
	}
	return firstHop, nil
}

func (g *GateProxy) dialJumpChain(ctx context.Context, plan *TaskRoutePlan, entry *ProxyEntry, target string) (net.Conn, error) {
	if len(plan.JumpHosts) == 0 {
		return dialViaProxy(ctx, entry, target)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var current net.Conn
	var err error
	first := plan.JumpHosts[0]
	firstAddr := addrOf(first.Host, first.Port)
	if entry != nil {
		current, err = dialViaProxy(ctx, entry, firstAddr)
	} else {
		current, err = dialer.DialContext(ctx, "tcp", firstAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("egress: dial jump host %s: %w", firstAddr, err)
	}
	// Wrap the first connection in SSH and forward through each hop.
	var sshClient *ssh.Client
	for i, hop := range plan.JumpHosts {
		hopAddr := addrOf(hop.Host, hop.Port)
		cfg, cfgErr := sshConfig(hop)
		if cfgErr != nil {
			current.Close()
			return nil, cfgErr
		}
		var c ssh.Conn
		var chans <-chan ssh.NewChannel
		var reqs <-chan *ssh.Request
		if i == 0 {
			c, chans, reqs, err = ssh.NewClientConn(current, hopAddr, cfg)
			if err != nil {
				current.Close()
				return nil, fmt.Errorf("egress: ssh handshake %s: %w", hopAddr, err)
			}
		} else {
			conn, dialErr := sshClient.Dial("tcp", hopAddr)
			if dialErr != nil {
				sshClient.Close()
				return nil, fmt.Errorf("egress: ssh hop %s: %w", hopAddr, dialErr)
			}
			c, chans, reqs, err = ssh.NewClientConn(conn, hopAddr, cfg)
			if err != nil {
				conn.Close()
				sshClient.Close()
				return nil, fmt.Errorf("egress: ssh handshake %s: %w", hopAddr, err)
			}
		}
		sshClient = ssh.NewClient(c, chans, reqs)
	}
	conn, err := sshClient.Dial("tcp", target)
	if err != nil {
		sshClient.Close()
		return nil, fmt.Errorf("egress: ssh dial target %s: %w", target, err)
	}
	// Closing sshClient must not kill the returned channel; wrap the conn so
	// closing the returned conn closes the underlying SSH session too.
	return &sshWrappedConn{Conn: conn, closeBoth: func() {
		conn.Close()
		sshClient.Close()
	}}, nil
}

type sshWrappedConn struct {
	net.Conn
	closeBoth func()
}

func (c *sshWrappedConn) Close() error {
	c.closeBoth()
	return nil
}

func sshConfig(hop JumpHost) (*ssh.ClientConfig, error) {
	user := hop.User
	if user == "" {
		user = "root"
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Timeout:         10 * time.Second,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // shortcut: operator-supplied jump hosts, no known_hosts pinning yet
	}
	if hop.Identity != "" {
		key, err := os.ReadFile(hop.Identity)
		if err != nil {
			return nil, fmt.Errorf("egress: jump identity %s: %w", hop.Identity, err)
		}
		signer, err := ssh.ParsePrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("egress: jump identity %s: %w", hop.Identity, err)
		}
		cfg.Auth = append(cfg.Auth, ssh.PublicKeys(signer))
	}
	if hop.Password != "" {
		cfg.Auth = append(cfg.Auth, ssh.Password(hop.Password))
	}
	if len(cfg.Auth) == 0 {
		return nil, fmt.Errorf("egress: jump host %s has no identity or password", hop.Host)
	}
	return cfg, nil
}

func addrOf(host string, port int) string {
	if port <= 0 {
		port = 80
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// dialViaProxy opens a tunnel to target through one HTTP(S) or SOCKS5 proxy.
func dialViaProxy(ctx context.Context, entry *ProxyEntry, target string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addrOf(entry.Host, entry.Port))
	if err != nil {
		return nil, fmt.Errorf("egress: dial proxy %s: %w", entry.RedactedURI(), err)
	}
	scheme := strings.ToLower(entry.Scheme)
	if scheme == "socks5" || scheme == "socks5h" {
		if err := socks5Handshake(conn, entry, target, scheme == "socks5h"); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}
	// HTTP CONNECT
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if entry.Username != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(entry.Username+":"+entry.Password)) + "\r\n"
	}
	req += "\r\n"
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("egress: proxy CONNECT failed: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("egress: proxy CONNECT returned %s", resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func socks5Handshake(conn net.Conn, entry *ProxyEntry, target string, remoteDNS bool) error {
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	methods := []byte{0x00}
	if entry.Username != "" {
		methods = []byte{0x00, 0x02}
	}
	greet := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return err
	}
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	if hdr[0] != 0x05 {
		return errors.New("egress: invalid SOCKS5 greeting")
	}
	if hdr[1] == 0x02 {
		if entry.Username == "" {
			return errors.New("egress: SOCKS5 proxy requires authentication")
		}
		u, p := []byte(entry.Username), []byte(entry.Password)
		buf := append([]byte{0x01, byte(len(u))}, u...)
		buf = append(buf, byte(len(p)))
		buf = append(buf, p...)
		if _, err := conn.Write(buf); err != nil {
			return err
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(conn, ar); err != nil {
			return err
		}
		if ar[1] != 0x00 {
			return errors.New("egress: SOCKS5 authentication failed")
		}
	} else if hdr[1] != 0x00 {
		return fmt.Errorf("egress: SOCKS5 no acceptable auth method (%d)", hdr[1])
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, _ := strconv.Atoi(portStr)
	req := []byte{0x05, 0x01, 0x00}
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	case ip != nil:
		req = append(req, 0x04)
		req = append(req, ip.To16()...)
	default:
		if remoteDNS {
			req = append(req, 0x03, byte(len(host)))
			req = append(req, []byte(host)...)
		} else {
			ips, err := net.LookupHost(host)
			if err != nil || len(ips) == 0 {
				return fmt.Errorf("egress: resolve %s: %w", host, err)
			}
			parsed := net.ParseIP(ips[0]).To4()
			if parsed == nil {
				return fmt.Errorf("egress: resolve %s: no IPv4", host)
			}
			req = append(req, 0x01)
			req = append(req, parsed...)
		}
	}
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fmt.Errorf("egress: SOCKS5 connect failed (code %d)", head[1])
	}
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return err
		}
		skip = int(l[0])
	default:
		return fmt.Errorf("egress: SOCKS5 bad address type %d", head[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, skip+2)); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}
