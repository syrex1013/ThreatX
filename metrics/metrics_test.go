package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRenderAndMiddleware(t *testing.T) {
	h := Middleware(Handler())
	h2 := Middleware(httpHandler(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) }))
	rr := httptest.NewRecorder()
	h2.ServeHTTP(rr, httptest.NewRequest("POST", "/api/x", nil))
	if rr.Code != 201 {
		t.Fatalf("status = %d", rr.Code)
	}
	ObserveHTTP("GET", 200, 10*time.Millisecond)
	ObserveLLM("claude-x", "ok", 10, 5, 2, 1)
	ObserveVerification("verified")
	out := Render()
	for _, want := range []string{
		`threatx_http_requests_total{method="POST",status="201"} 1`,
		`threatx_http_requests_total{method="GET",status="200"} 1`,
		`threatx_llm_calls_total{model="claude-x",status="ok"} 1`,
		`threatx_llm_tokens_total{model="claude-x",kind="input"} 10`,
		`threatx_verification_total{status="verified"} 1`,
		`go_goroutines`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("render missing %q:\n%s", want, out)
		}
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/api/metrics", nil))
	if !strings.Contains(rr.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("content-type = %q", rr.Header().Get("Content-Type"))
	}
}

type httpHandler func(w http.ResponseWriter, r *http.Request)

func (f httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) { f(w, r) }
