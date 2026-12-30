package server

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	pgdb "github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/traffic"
)

// Task-scoped headless browser traffic capture: one loopback proxy per task,
// bound to the task via task_proxy_bindings, recording exchanges into the
// shared traffic store. It never binds a non-loopback address and never
// changes the task's scope.

type browserCaptureKey struct {
	m      *Manager
	taskID int64
}

type browserCaptureServer struct {
	addr string
	srv  *http.Server
	ln   net.Listener
}

var (
	browserCapturesMu sync.Mutex
	browserCaptures   = map[browserCaptureKey]*browserCaptureServer{}
)

// StartBrowserCapture starts (or returns the existing) loopback capture proxy
// for a task. The returned address is host:port safe for HTTP_PROXY.
func (m *Manager) StartBrowserCapture(taskID int64) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("browser capture: task id required")
	}
	key := browserCaptureKey{m: m, taskID: taskID}
	browserCapturesMu.Lock()
	if existing := browserCaptures[key]; existing != nil {
		addr := existing.addr
		browserCapturesMu.Unlock()
		return addr, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		browserCapturesMu.Unlock()
		return "", err
	}
	bc := &browserCaptureServer{addr: ln.Addr().String(), ln: ln}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.serveBrowserCapture(w, r, taskID)
	})
	bc.srv = &http.Server{Handler: handler, ReadHeaderTimeout: 15 * time.Second}
	browserCaptures[key] = bc
	browserCapturesMu.Unlock()
	go func() { _ = bc.srv.Serve(ln) }()

	if m.assets != nil {
		_, _ = m.assets.UpsertTaskProxyBinding(taskID, pgdb.TaskProxyBinding{
			LoopbackAddr: bc.addr, Mode: "browser_capture", ProxyID: "browser-capture",
		})
	}
	return bc.addr, nil
}

// StopBrowserCapture stops the task's capture proxy and removes its binding.
func (m *Manager) StopBrowserCapture(taskID int64) error {
	key := browserCaptureKey{m: m, taskID: taskID}
	browserCapturesMu.Lock()
	bc := browserCaptures[key]
	delete(browserCaptures, key)
	browserCapturesMu.Unlock()
	if bc != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = bc.srv.Shutdown(ctx)
		cancel()
	}
	if m.assets != nil {
		_, _ = m.assets.DeleteTaskProxyBindings(taskID, "browser_capture")
	}
	return nil
}

// StopAllBrowserCaptures is called on manager shutdown.
func (m *Manager) StopAllBrowserCaptures() {
	browserCapturesMu.Lock()
	var keys []browserCaptureKey
	for k := range browserCaptures {
		if k.m == m {
			keys = append(keys, k)
		}
	}
	browserCapturesMu.Unlock()
	for _, k := range keys {
		_ = m.StopBrowserCapture(k.taskID)
	}
}

func (m *Manager) serveBrowserCapture(w http.ResponseWriter, r *http.Request, taskID int64) {
	if m.traffic == nil {
		http.Error(w, "traffic store unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodConnect {
		m.serveCaptureConnect(w, r, taskID)
		return
	}
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "absolute URL required for proxy requests", http.StatusBadRequest)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	copyHeaders(outReq.Header, r.Header)
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext}}
	resp, err := client.Do(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	resp.Body.Close()
	_ = m.traffic.RecordExternal(traffic.ExternalExchange{
		Method: r.Method, URL: r.URL.String(), Status: resp.StatusCode,
		RequestHeaders: headerMap(r.Header), RequestBody: string(body),
		ResponseHeaders: headerMap(resp.Header), ResponseBody: string(respBody),
	})
	fp := traffic.AnalyzeResponse(resp.StatusCode, headerMap(resp.Header), string(respBody))
	if len(fp.Labels) > 0 {
		_, _ = m.traffic.RecordLatestExchangeFingerprint(r.URL.String(), fp)
	}
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (m *Manager) serveCaptureConnect(w http.ResponseWriter, r *http.Request, taskID int64) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	target := r.Host
	upstream, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(r.Context(), "tcp", target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	clientConn, rw, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	_ = m.traffic.RecordExternal(traffic.ExternalExchange{
		Method: "CONNECT", URL: "https://" + target + "/", Status: 200,
		RequestHeaders:  map[string]string{"Host": target},
		ResponseHeaders: map[string]string{"Tunnel": "opaque"},
		ResponseBody:    "[tunneled TLS; per-request bodies are captured on decrypt]",
	})
	go func() {
		defer upstream.Close()
		defer clientConn.Close()
		_, _ = io.Copy(upstream, rw.Reader)
	}()
	go func() {
		defer upstream.Close()
		defer clientConn.Close()
		_, _ = bufio.NewReader(upstream).WriteTo(clientConn)
	}()
}

func headerMap(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vs := range h {
		out[k] = strings.Join(vs, ", ")
	}
	return out
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		if strings.EqualFold(k, "Proxy-Connection") {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}
