package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestHTTPImpersonateCookiesAndChallengeDetection(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	if exec.Command("python3", "-c", "import curl_cffi").Run() != nil {
		t.Skip("curl_cffi unavailable")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") == "cf_clearance=ok" {
			_, _ = w.Write([]byte("cleared ua=" + r.UserAgent()))
			return
		}
		w.Header().Set("CF-Mitigated", "challenge")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("<title>Just a moment...</title>"))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "")
	var tool actool.CoreTool
	for _, tl := range ts.WorkerTools() {
		if tl.Name() == "http_impersonate" {
			tool = tl
			break
		}
	}
	if tool == nil {
		t.Fatal("http_impersonate not registered")
	}

	challengeIn, _ := json.Marshal(map[string]any{"url": srv.URL, "impersonate": "chrome131"})
	challengeRes, err := tool.Call(context.Background(), challengeIn, nil)
	if err != nil || challengeRes.IsError {
		t.Fatalf("challenge call err=%v result=%s", err, challengeRes.Flatten())
	}
	challengeText := challengeRes.Flatten()
	if !strings.Contains(challengeText, `"challenge_detected": true`) ||
		!strings.Contains(challengeText, `"cf_mitigated": "challenge"`) {
		t.Fatalf("challenge not reported: %s", challengeText)
	}

	clearedIn, _ := json.Marshal(map[string]any{
		"url":         srv.URL,
		"impersonate": "chrome131",
		"cookies":     map[string]string{"cf_clearance": "ok"},
		"user_agent":  "TestUA/1.0",
	})
	clearedRes, err := tool.Call(context.Background(), clearedIn, nil)
	if err != nil || clearedRes.IsError {
		t.Fatalf("cleared call err=%v result=%s", err, clearedRes.Flatten())
	}
	clearedText := clearedRes.Flatten()
	if !strings.Contains(clearedText, "cleared ua=TestUA/1.0") {
		t.Fatalf("cookies/user_agent not applied: %s", clearedText)
	}
	if !strings.Contains(clearedText, `"challenge_detected": false`) {
		t.Fatalf("cleared response flagged as challenge: %s", clearedText)
	}
}

func TestHTTPImpersonateToolDirect(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	if exec.Command("python3", "-c", "import curl_cffi").Run() != nil {
		t.Skip("curl_cffi unavailable")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Waf-Bypass", "1")
		_, _ = w.Write([]byte("through-impersonate"))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "")
	var tool actool.CoreTool
	for _, tl := range ts.WorkerTools() {
		if tl.Name() == "http_impersonate" {
			tool = tl
			break
		}
	}
	if tool == nil {
		t.Fatal("http_impersonate not registered")
	}
	in, _ := json.Marshal(map[string]any{"url": srv.URL, "impersonate": "chrome131"})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("call err=%v result=%s", err, res.Flatten())
	}
	text := res.Flatten()
	if !strings.Contains(text, "through-impersonate") {
		t.Fatalf("body missing from output: %s", text)
	}
	if !strings.Contains(text, `"chrome131"`) {
		t.Fatalf("profile missing from output: %s", text)
	}
}
