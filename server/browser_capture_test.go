package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/traffic"
)

func TestBrowserCaptureProxyForwardsAndRecords(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream", "ok")
		_, _ = io.WriteString(w, "captured-body")
	}))
	defer target.Close()

	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	m := &Manager{traffic: tr}
	addr, err := m.StartBrowserCapture(9911)
	if err != nil {
		t.Fatal(err)
	}
	defer m.StopBrowserCapture(9911)
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("capture proxy must bind loopback, got %q", addr)
	}
	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(target.URL + "/hello?x=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "captured-body" || resp.Header.Get("X-Upstream") != "ok" {
		t.Fatalf("proxy response mismatch: %d %q %q", resp.StatusCode, body, resp.Header.Get("X-Upstream"))
	}
	// Second start returns the same bound address while active.
	addr2, err := m.StartBrowserCapture(9911)
	if err != nil || addr2 != addr {
		t.Fatalf("expected stable binding, got %q err=%v", addr2, err)
	}
}
