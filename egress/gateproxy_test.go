package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGateProxyDirectAndScopeGate(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-direct")
	}))
	defer target.Close()

	var gateCalls atomic.Int32
	gate := func(ctx context.Context, network, addr string) (net.Conn, error) {
		gateCalls.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	gp, err := StartGateProxy(context.Background(), gate, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gp.Close()

	body := proxyGet(t, gp.URL(), target.URL)
	if body != "ok-direct" {
		t.Fatalf("body = %q", body)
	}
	if gateCalls.Load() == 0 {
		t.Fatal("gate was not consulted")
	}
}

func TestGateProxyThroughHTTPProxy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-upstream")
	}))
	defer target.Close()

	var connects atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		connects.Add(1)
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			up.Close()
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		client, rw, err := hj.Hijack()
		if err != nil {
			up.Close()
			return
		}
		_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go tunnel(client, rw.Reader, up)
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	plan := &TaskRoutePlan{
		TaskID: 1, ScopeTaskID: 1, Mode: "proxy",
		Pool: []ProxyEntry{{ID: "p1", Scheme: "http", Host: host, Port: port, Healthy: true}},
	}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	gate := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	gp, err := StartGateProxy(context.Background(), gate, plan)
	if err != nil {
		t.Fatal(err)
	}
	defer gp.Close()

	if body := proxyGet(t, gp.URL(), target.URL); body != "ok-upstream" {
		t.Fatalf("body = %q", body)
	}
	if connects.Load() == 0 {
		t.Fatal("upstream proxy was not used")
	}
}

func TestGateProxyThroughSOCKS5(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-socks")
	}))
	defer target.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var used atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				used.Add(1)
				serveTestSOCKS5(c)
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	plan := &TaskRoutePlan{
		TaskID: 1, ScopeTaskID: 1, Mode: "proxy",
		Pool: []ProxyEntry{{ID: "s1", Scheme: "socks5h", Host: host, Port: port, Healthy: true}},
	}
	gp, err := StartGateProxy(context.Background(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}, plan)
	if err != nil {
		t.Fatal(err)
	}
	defer gp.Close()

	if body := proxyGet(t, gp.URL(), target.URL); body != "ok-socks" {
		t.Fatalf("body = %q", body)
	}
	if used.Load() == 0 {
		t.Fatal("SOCKS5 proxy was not used")
	}
}

func TestGateProxyFailsClosedWhenPoolExhausted(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "should-not-reach")
	}))
	defer target.Close()

	plan := &TaskRoutePlan{
		TaskID: 1, ScopeTaskID: 1, Mode: "proxy",
		Pool: []ProxyEntry{{ID: "p1", Scheme: "http", Host: "127.0.0.1", Port: 1, Healthy: false, Failures: 3}},
	}
	gp, err := StartGateProxy(context.Background(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}, plan)
	if err != nil {
		t.Fatal(err)
	}
	defer gp.Close()

	if _, err := gatewayGet(gp.URL(), target.URL); err == nil {
		t.Fatal("expected error when proxy pool is exhausted")
	} else if !strings.Contains(err.Error(), "502") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGateProxyEmptyRouteFailsClosed(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "should-not-reach")
	}))
	defer target.Close()
	plan := &TaskRoutePlan{TaskID: 1, ScopeTaskID: 1, Mode: "proxy"}
	gp, err := StartGateProxy(context.Background(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}, plan)
	if err != nil {
		t.Fatal(err)
	}
	defer gp.Close()
	if _, err := gatewayGet(gp.URL(), target.URL); err == nil {
		t.Fatal("expected fail-closed error for empty proxy plan")
	} else if !strings.Contains(err.Error(), "502") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGateProxyGateDenialPropagates(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "should-not-reach")
	}))
	defer target.Close()

	gp, err := StartGateProxy(context.Background(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("TARGET_BLOCKED")
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gp.Close()

	if _, err := gatewayGet(gp.URL(), target.URL); err == nil {
		t.Fatal("expected gate denial")
	} else if !strings.Contains(err.Error(), "502") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGateProxyDialContextTunnelsRaw(t *testing.T) {
	term := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "raw-ok")
	}))
	defer term.Close()
	u, _ := url.Parse(term.URL)

	gp, err := StartGateProxy(context.Background(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gp.Close()
	conn, err := gp.DialContext(context.Background(), "tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+u.Host+"\r\nConnection: close\r\n\r\n")
	b, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "raw-ok") {
		t.Fatalf("response = %q", b)
	}
}

func TestRoutePlanStoredRoundTripAndRedaction(t *testing.T) {
	plan := &TaskRoutePlan{
		TaskID: 7, ScopeTaskID: 7, Mode: "proxy",
		Pool:      []ProxyEntry{{ID: "p1", Scheme: "http", Host: "127.0.0.1", Port: 8080, Username: "u", Password: "s3cret", Healthy: true}},
		JumpHosts: []JumpHost{{Host: "jump.example", Port: 22, User: "ops", Password: "jpw"}},
	}
	raw, err := plan.MarshalStored()
	if err != nil {
		t.Fatal(err)
	}
	back, err := UnmarshalStored(7, raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Pool) != 1 || back.Pool[0].Password != "s3cret" || back.JumpHosts[0].Password != "jpw" {
		t.Fatalf("round trip lost credentials: %+v", back)
	}
	pub, _ := json.Marshal(plan.Pool[0])
	if strings.Contains(string(pub), "s3cret") {
		t.Fatalf("JSON leaked proxy password: %s", pub)
	}
	red, _ := json.Marshal(plan.Redacted())
	if strings.Contains(string(red), "s3cret") || strings.Contains(string(red), "jpw") {
		t.Fatalf("redacted plan leaked credential: %s", red)
	}
	if empty, _ := UnmarshalStored(7, []byte("{}")); empty != nil {
		t.Fatalf("empty plan should decode to nil, got %+v", empty)
	}
}

func TestGateProxyConnectTunnel(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "connect-ok")
	}))
	defer target.Close()

	gp, err := StartGateProxy(context.Background(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gp.Close()

	pu, err := url.Parse(gp.URL())
	if err != nil {
		t.Fatal(err)
	}
	targetHost := strings.TrimPrefix(target.URL, "http://")
	conn, err := net.Dial("tcp", pu.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT "+targetHost+" HTTP/1.1\r\nHost: "+targetHost+"\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("no response to CONNECT: %v", err)
	}
	if !strings.Contains(resp, "200") {
		t.Fatalf("CONNECT failed: %q", resp)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+targetHost+"\r\nConnection: close\r\n\r\n")
	// tunnel copies upstream->client before waiting for client->upstream EOF,
	// so read with a deadline instead of waiting for the server to close.
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	body, _ := io.ReadAll(conn)
	conn.Close() // unblocks tunnel's client->upstream copy and lets it clean up
	if !strings.Contains(string(body), "connect-ok") {
		t.Fatalf("tunnel body = %q", body)
	}
}

func proxyGet(t *testing.T, proxyURL, target string) string {
	t.Helper()
	b, err := gatewayGet(proxyURL, target)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func gatewayGet(proxyURL, target string) (string, error) {
	pu, err := url.Parse(proxyURL)
	if err != nil {
		return "", err
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	resp, err := client.Get(target)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("status " + resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// serveTestSOCKS5 accepts no-auth SOCKS5, resolves the requested domain
// locally, and pipes to the target.
func serveTestSOCKS5(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return
		}
		name := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, name); err != nil {
			return
		}
		host = string(name)
	default:
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(pb[0])<<8 | int(pb[1])
	up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, br)
		close(done)
	}()
	_, _ = io.Copy(c, up)
	<-done
}
