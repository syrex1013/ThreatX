package jepa

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewClientRejectsNonLoopback(t *testing.T) {
	for _, raw := range []string{"http://192.168.1.5:8765", "http://example.com:8765", "ftp://127.0.0.1:8765", "bad"} {
		if _, err := NewClient(raw, time.Second); err == nil {
			t.Errorf("NewClient(%q) succeeded, want non-loopback error", raw)
		}
	}
	if _, err := NewClient("http://127.0.0.1:8765", time.Second); err != nil {
		t.Fatalf("loopback endpoint rejected: %v", err)
	}
}

func TestPredictRedactsAndMarksAdvisory(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/predict" {
			t.Errorf("path = %s", r.URL.Path)
		}
		var req struct {
			Snapshot Snapshot `json:"snapshot"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		got = req.Snapshot.Goal + "|" + strings.Join(req.Snapshot.FailedAngles, ",")
		_, _ = w.Write([]byte(`{"model_version":"jepa-test-1","hints":[{"kind":"avoid","text":"try another path"}]}`))
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pred, err := c.Predict(context.Background(), Snapshot{
		Goal:         "login with password=hunter2 and token=abc123",
		FailedAngles: []string{"Authorization: Bearer supersecrettoken123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "hunter2") || strings.Contains(got, "abc123") || strings.Contains(got, "supersecrettoken123") {
		t.Fatalf("snapshot was not redacted: %q", got)
	}
	if pred.ModelVersion != "jepa-test-1" || len(pred.Hints) != 1 || !pred.Hints[0].AdvisoryOnly {
		t.Fatalf("unexpected prediction: %+v", pred)
	}
}

func TestPredictTimeoutAndStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		_, _ = w.Write([]byte(`{"model_version":"x","hints":[]}`))
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Predict(context.Background(), Snapshot{Goal: "x"}); err == nil {
		t.Fatal("expected timeout error")
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer bad.Close()
	c2, _ := NewClient(bad.URL, time.Second)
	if _, err := c2.Predict(context.Background(), Snapshot{}); err == nil {
		t.Fatal("expected HTTP status error")
	}
}

func TestHintsAreCappedAndBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hints := make([]map[string]any, 0, 20)
		for i := 0; i < 20; i++ {
			hints = append(hints, map[string]any{"text": strings.Repeat("x", 700)})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"model_version": "v", "hints": hints})
	}))
	defer srv.Close()
	c, _ := NewClient(srv.URL, time.Second)
	pred, err := c.Predict(context.Background(), Snapshot{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pred.Hints) != maxHints {
		t.Fatalf("hints = %d, want %d", len(pred.Hints), maxHints)
	}
	for _, h := range pred.Hints {
		if len([]rune(h.Text)) > 501 || !h.AdvisoryOnly {
			t.Fatalf("hint not bounded/advisory: %+v", h)
		}
	}
}

func TestFromEnvRequiresExplicitOptIn(t *testing.T) {
	t.Setenv("THREATX_JEPA_ENABLED", "")
	t.Setenv("THREATX_JEPA", "")
	if _, ok := FromEnv(); ok {
		t.Fatal("JEPA must be off by default")
	}
	t.Setenv("THREATX_JEPA_ENABLED", "1")
	t.Setenv("THREATX_JEPA_URL", "http://127.0.0.1:8765")
	if c, ok := FromEnv(); !ok || c == nil {
		t.Fatal("JEPA did not enable on explicit opt-in")
	}
	t.Setenv("THREATX_JEPA_URL", "http://192.168.1.9:8765")
	if _, ok := FromEnv(); ok {
		t.Fatal("non-loopback endpoint must be rejected")
	}
}
