package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/syrex1013/ThreatX/sandbox"
)

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func newHTTPProxyDialer(rawProxy string) (*url.URL, func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	u, err := url.Parse(rawProxy)
	if err != nil {
		return nil, nil, fmt.Errorf("parse THREATX_UPSTREAM_PROXY: %w", err)
	}
	if u.Scheme != "http" {
		return nil, nil, fmt.Errorf("unsupported THREATX_UPSTREAM_PROXY scheme %q (use http://)", u.Scheme)
	}
	proxyHost := u.Host
	if _, _, err := net.SplitHostPort(proxyHost); err != nil {
		proxyHost = net.JoinHostPort(u.Hostname(), "80")
	}
	var authHeader string
	if u.User != nil {
		authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.String()))
	}
	baseDialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return u, func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := baseDialer.DialContext(ctx, "tcp", proxyHost)
		if err != nil {
			return nil, err
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		} else {
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		}
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
		if authHeader != "" {
			req += "Proxy-Authorization: " + authHeader + "\r\n"
		}
		req += "\r\n"
		if _, err := conn.Write([]byte(req)); err != nil {
			conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			conn.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			conn.Close()
			return nil, fmt.Errorf("upstream proxy CONNECT %s failed: %s", addr, resp.Status)
		}
		_ = conn.SetDeadline(time.Time{})
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	}, nil
}

func main() {
	taskID := strings.TrimSpace(os.Getenv("THREATX_TASK_ID"))
	domains := sandbox.ParseCSV(os.Getenv("THREATX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(os.Getenv("THREATX_SCOPE_CIDRS"))
	httpPort := envInt("THREATX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("THREATX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := strings.TrimSpace(os.Getenv("THREATX_EGRESS_LOG_PATH"))
	if logPath == "" && taskID != "" {
		logPath = fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}

	logger := sandbox.NewEgressLogger(taskID, logPath, os.Stdout)
	defer logger.Close()

	policy, err := sandbox.NewEgressPolicy(taskID, domains, cidrs, logger)
	if err != nil {
		log.Fatalf("[egress-proxy] invalid scope policy: %v", err)
	}
	proxy := sandbox.NewEgressProxy(policy)
	if upstream := strings.TrimSpace(os.Getenv("THREATX_UPSTREAM_PROXY")); upstream != "" {
		u, dialer, err := newHTTPProxyDialer(upstream)
		if err != nil {
			log.Fatalf("[egress-proxy] %v", err)
		}
		policy.Dialer = dialer
		proxy.UpstreamProxy = u
		log.Printf("[egress-proxy] upstream proxy enabled: %s", upstream)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dnsUpstream := strings.TrimSpace(os.Getenv("THREATX_DNS_UPSTREAM"))
	if dnsUpstream == "" {
		dnsUpstream = "127.0.0.11:53"
	}
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("THREATX_DNS_FORWARDER")), "off") {
		if _, err := sandbox.StartDNSForwarder(ctx, ":53", dnsUpstream); err != nil {
			log.Printf("[egress-proxy] dns forwarder disabled (workers keep embedded DNS only): %v", err)
		} else {
			log.Printf("[egress-proxy] dns forwarder on :53 -> %s", dnsUpstream)
		}
	}

	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s domains=%d cidrs=%d", taskID, httpAddr, socksAddr, len(domains), len(cidrs))
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-proxy] failed: %v", err)
	}
}
