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
