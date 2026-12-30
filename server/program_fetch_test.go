package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractProgramText(t *testing.T) {
	html := `<html><head><style>.x{color:red} secretstyle</style><script>var s="secretline";</script></head><body><h1>Scope</h1> <p>Test   only\n\t api.example.com</p><script>bad()</script></body></html>`
	text := extractProgramText([]byte(html))
	if strings.Contains(text, "secret") || strings.Contains(text, "bad()") {
		t.Fatalf("script/style leaked: %q", text)
	}
	if !strings.Contains(text, "Scope") || !strings.Contains(text, "api.example.com") {
		t.Fatalf("missing expected text: %q", text)
	}
	if strings.Contains(text, "  ") {
		t.Fatalf("whitespace not collapsed: %q", text)
	}
}

func TestExtractProgramHosts(t *testing.T) {
	html := `<html><body><a href="https://api.example.com/docs">a</a><a href="https://bugcrowd.com/x">b</a><a href="/rel">r</a> visit www.example.com and API.Example.COM again, other.io, hackerone.com, sub.hackerone.com</body></html>`
	text := extractProgramText([]byte(html))
	hosts := extractProgramHosts([]byte(html), text, "bugcrowd")
	joined := strings.Join(hosts, ",")
	for _, want := range []string{"api.example.com", "www.example.com", "other.io"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("hosts %v missing %s", hosts, want)
		}
	}
	for _, bad := range []string{"bugcrowd.com", "hackerone.com"} {
		for _, h := range hosts {
			if h == bad || strings.HasSuffix(h, "."+bad) {
				t.Fatalf("platform host retained: %v", hosts)
			}
		}
	}
	count := 0
	for _, h := range hosts {
		if h == "api.example.com" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("dedupe failed: %v", hosts)
	}
	for i := 1; i < len(hosts); i++ {
		if hosts[i-1] > hosts[i] {
			t.Fatalf("not sorted: %v", hosts)
		}
	}
}

func TestFetchProgramPage(t *testing.T) {
	t.Setenv("THREATX_NOTIFY_ALLOW_LOCAL", "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()
	body, err := fetchProgramPage(context.Background(), srv.URL+"/prog")
	if err != nil || string(body) != "<html>ok</html>" {
		t.Fatalf("fetch ok: %s %v", body, err)
	}
	if _, err := fetchProgramPage(context.Background(), srv.URL+"/missing"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("fetch 404 err=%v", err)
	}
}
