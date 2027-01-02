package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

func TestSSRFInjectTargetsQueryParam(t *testing.T) {
	targets, err := SSRFInjectTargets("https://t.example/fetch?url=x&a=b", "url", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 16 {
		t.Fatalf("want 16 injected targets, got %d", len(targets))
	}
	found := map[string]bool{}
	for _, tg := range targets {
		found[tg.Label] = true
		q := url.Values{"a": {"b"}, "url": {tURL(tg.Label)}}
		want := "https://t.example/fetch?" + q.Encode()
		if tg.URL != want {
			t.Fatalf("label %s: URL = %q, want %q", tg.Label, tg.URL, want)
		}
		if tg.Method != http.MethodGet {
			t.Fatalf("method = %q", tg.Method)
		}
	}
	if !found["loopback-127.0.0.1"] || !found["aws-imds"] {
		t.Fatalf("missing destinations: %v", found)
	}
}

func TestSSRFInjectTargetsHeader(t *testing.T) {
	targets, err := SSRFInjectTargets("http://t.example/api", "", "X-Forwarded-Host", "POST")
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range targets {
		if tg.URL != "http://t.example/api" || tg.Header != "X-Forwarded-Host" || tg.Payload == "" {
			t.Fatalf("bad header target: %+v", tg)
		}
	}
}

func TestSSRFInjectTargetsRejects(t *testing.T) {
	if _, err := SSRFInjectTargets("http://t.example", "", "", ""); err == nil {
		t.Fatal("want error without param/header")
	}
	if _, err := SSRFInjectTargets("http://t.example", "u", "h", ""); err == nil {
		t.Fatal("want error with both param and header")
	}
	if _, err := SSRFInjectTargets("ftp://t.example", "u", "", ""); err == nil {
		t.Fatal("want error for non-http scheme")
	}
}

// tURL maps a destination label to the destination URL SSRFInjectTargets
// places into the query/header for it.
func tURL(label string) string {
	for _, d := range ssrfTargets() {
		if d.Label == label {
			return d.URL
		}
	}
	return ""
}

func TestSSRFInjectModeSendsPayload(t *testing.T) {
	var mu sync.Mutex
	var gotPath, gotParam string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath = r.URL.Path
		gotParam = r.URL.Query().Get("next")
		mu.Unlock()
		w.WriteHeader(201)
	}))
	defer srv.Close()
	client := &http.Client{Timeout: 2 * time.Second}
	targets, err := SSRFInjectTargets(srv.URL+"/start", "next", "", "")
	if err != nil {
		t.Fatal(err)
	}
	res := SSRFProbe(context.Background(), client, targets)
	if len(res) != 16 {
		t.Fatalf("want 16 results, got %d", len(res))
	}
	// Every request must reach the server; the last seen param carries the
	// last injected destination.
	for _, r := range res {
		if r.Error != "" || r.Status != 201 {
			t.Fatalf("target %s: status=%d err=%s", r.Label, r.Status, r.Error)
		}
	}
	// The destination of the final completed probe must have arrived encoded.
	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/start" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotParam == "" {
		t.Fatal("injected param never arrived")
	}
}
