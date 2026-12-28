package ingest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFOFAQueryAndRedaction(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != "k-secret" {
			t.Errorf("missing key")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": false, "size": 1,
			"results": [][]any{{"1.2.3.4:80", "1.2.3.4", "80", "example.com", "login", "nginx"}},
		})
	}))
	defer ts.Close()
	prev, err := Query(context.Background(), FOFAConfig{Endpoint: ts.URL, Email: "a@b.c", Key: "k-secret"}, `domain="example.com"`)
	if err != nil {
		t.Fatal(err)
	}
	if len(prev.Assets) != 1 || prev.Assets[0].IP != "1.2.3.4" || prev.Approved {
		t.Fatalf("unexpected preview: %+v", prev)
	}
	Approve(prev)
	if !prev.Approved {
		t.Fatal("approval not set")
	}
	// Error path must not leak the key.
	ts2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"error": true, "errmsg": "bad key k-secret"})
	}))
	defer ts2.Close()
	_, err = Query(context.Background(), FOFAConfig{Endpoint: ts2.URL, Key: "k-secret"}, "q")
	if err == nil || strings.Contains(err.Error(), "k-secret") {
		t.Fatalf("expected redacted error, got %v", err)
	}
}
