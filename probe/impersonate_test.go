package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func curlCffiAvailable() bool {
	if _, err := exec.LookPath("python3"); err != nil {
		return false
	}
	return exec.Command("python3", "-c", "import curl_cffi").Run() == nil
}

func TestImpersonateEcho(t *testing.T) {
	if !curlCffiAvailable() {
		t.Skip("curl_cffi not installed")
	}
	var gotHeader, gotBody, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Test-Impersonate")
		gotMethod = r.Method
		var doc map[string]string
		_ = json.NewDecoder(r.Body).Decode(&doc)
		gotBody = doc["probe"]
		w.Header().Set("X-Reply", "yes")
		_ = json.NewEncoder(w).Encode(map[string]string{"ok": "true"})
	}))
	defer srv.Close()

	res, err := Impersonate(context.Background(), ImpersonateRequest{
		URL: srv.URL, Method: "POST",
		Headers:     map[string]string{"X-Test-Impersonate": "one"},
		Body:        []byte(`{"probe":"two"}`),
		Impersonate: "chrome131", Timeout: 20 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 200 {
		t.Fatalf("status = %d", res.Status)
	}
	if gotHeader != "one" || gotBody != "two" || gotMethod != "POST" {
		t.Fatalf("echo mismatch: header=%q body=%q method=%q", gotHeader, gotBody, gotMethod)
	}
	if len(res.Headers["X-Reply"]) == 0 || res.Headers["X-Reply"][0] != "yes" {
		t.Fatalf("missing response header: %+v", res.Headers)
	}
	if !strings.Contains(string(res.Body), `"ok":"true"`) {
		t.Fatalf("body = %q", res.Body)
	}
	if res.Impersonate != "chrome131" || res.DurationMS < 0 {
		t.Fatalf("unexpected metadata: %+v", res)
	}
}

func TestImpersonateRejectsBadInput(t *testing.T) {
	if _, err := Impersonate(context.Background(), ImpersonateRequest{URL: "file:///etc/passwd"}); err == nil {
		t.Fatal("expected scheme validation")
	}
	if _, err := Impersonate(context.Background(), ImpersonateRequest{URL: "http://example.com", Impersonate: "not-a-profile"}); err == nil {
		t.Fatal("expected profile validation")
	}
}
