// Package metrics is a dependency-free in-process metrics registry that emits
// Prometheus text exposition format at /api/metrics.
package metrics

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type keyCount struct {
	labels string
	n      uint64
}

var (
	mu sync.Mutex

	httpRequests  = map[string]map[string]uint64{} // method -> status -> count
	httpDuration  = map[string]float64{}           // method -> seconds sum
	httpDurCount  = map[string]uint64{}
	httpInFlight  int64
	llmCalls      = map[string]map[string]uint64{} // model -> status -> count
	llmTokens     = map[string]map[string]uint64{} // model -> kind -> tokens
	verifications = map[string]uint64{}
	startedAt     = time.Now()
)

func esc(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

// ObserveHTTP records one completed HTTP request by method and status code.
func ObserveHTTP(method string, status int, dur time.Duration) {
	if method == "" {
		method = "GET"
	}
	mu.Lock()
	defer mu.Unlock()
	if httpRequests[method] == nil {
		httpRequests[method] = map[string]uint64{}
	}
	httpRequests[method][fmt.Sprintf("%d", status)]++
	httpDuration[method] += dur.Seconds()
	httpDurCount[method]++
}

// IncInFlight adjusts the in-flight request gauge.
func IncInFlight(delta int) {
	mu.Lock()
	httpInFlight += int64(delta)
	mu.Unlock()
}

// ObserveLLM records one LLM call's status and token usage.
func ObserveLLM(model, status string, input, output, cacheRead, cacheWrite int) {
	if model == "" {
		model = "unknown"
	}
	if status == "" {
		status = "ok"
	}
	mu.Lock()
	defer mu.Unlock()
	if llmCalls[model] == nil {
		llmCalls[model] = map[string]uint64{}
	}
	llmCalls[model][status]++
	if llmTokens[model] == nil {
		llmTokens[model] = map[string]uint64{}
	}
	llmTokens[model]["input"] += uint64(input)
	llmTokens[model]["output"] += uint64(output)
	llmTokens[model]["cache_read"] += uint64(cacheRead)
	llmTokens[model]["cache_write"] += uint64(cacheWrite)
}

// ObserveVerification increments the verification-outcome counter.
func ObserveVerification(status string) {
	if status == "" {
		status = "unknown"
	}
	mu.Lock()
	verifications[status]++
	mu.Unlock()
}

// Render writes the Prometheus text exposition of all registered metrics.
func Render() string {
	mu.Lock()
	defer mu.Unlock()
	var b strings.Builder

	b.WriteString("# HELP threatx_http_requests_total HTTP requests processed, by method and status.\n")
	b.WriteString("# TYPE threatx_http_requests_total counter\n")
	methods := sortedKeys(httpRequests)
	for _, m := range methods {
		for _, st := range sortedKeys(httpRequests[m]) {
			fmt.Fprintf(&b, "threatx_http_requests_total{method=\"%s\",status=\"%s\"} %d\n", esc(m), esc(st), httpRequests[m][st])
		}
	}

	b.WriteString("# HELP threatx_http_request_duration_seconds HTTP request latency.\n")
	b.WriteString("# TYPE threatx_http_request_duration_seconds summary\n")
	for _, m := range sortedKeysSeconds(httpDuration) {
		fmt.Fprintf(&b, "threatx_http_request_duration_seconds_sum{method=\"%s\"} %g\n", esc(m), httpDuration[m])
		fmt.Fprintf(&b, "threatx_http_request_duration_seconds_count{method=\"%s\"} %d\n", esc(m), httpDurCount[m])
	}

	b.WriteString("# HELP threatx_http_requests_in_flight Current in-flight HTTP requests.\n")
	b.WriteString("# TYPE threatx_http_requests_in_flight gauge\n")
	fmt.Fprintf(&b, "threatx_http_requests_in_flight %d\n", httpInFlight)

	b.WriteString("# HELP threatx_llm_calls_total LLM calls by model and status.\n")
	b.WriteString("# TYPE threatx_llm_calls_total counter\n")
	for _, model := range sortedKeys(llmCalls) {
		for _, st := range sortedKeys(llmCalls[model]) {
			fmt.Fprintf(&b, "threatx_llm_calls_total{model=\"%s\",status=\"%s\"} %d\n", esc(model), esc(st), llmCalls[model][st])
		}
	}

	b.WriteString("# HELP threatx_llm_tokens_total LLM tokens by model and kind.\n")
	b.WriteString("# TYPE threatx_llm_tokens_total counter\n")
	for _, model := range sortedKeys(llmTokens) {
		for _, kind := range sortedKeys(llmTokens[model]) {
			fmt.Fprintf(&b, "threatx_llm_tokens_total{model=\"%s\",kind=\"%s\"} %d\n", esc(model), esc(kind), llmTokens[model][kind])
		}
	}

	b.WriteString("# HELP threatx_verification_total Finding verification outcomes.\n")
	b.WriteString("# TYPE threatx_verification_total counter\n")
	for _, st := range sortedKeys(verifications) {
		fmt.Fprintf(&b, "threatx_verification_total{status=\"%s\"} %d\n", esc(st), verifications[st])
	}

	b.WriteString("# HELP threatx_uptime_seconds Process uptime.\n")
	b.WriteString("# TYPE threatx_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "threatx_uptime_seconds %g\n", time.Since(startedAt).Seconds())
	b.WriteString("# HELP go_goroutines Current goroutine count.\n")
	b.WriteString("# TYPE go_goroutines gauge\n")
	fmt.Fprintf(&b, "go_goroutines %d\n", runtime.NumGoroutine())
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeysSeconds(m map[string]float64) []string { return sortedKeys(m) }

// Handler serves the metrics exposition.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(Render()))
	})
}

// Middleware records HTTP requests and status codes around next.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		IncInFlight(1)
		defer IncInFlight(-1)
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		ObserveHTTP(r.Method, sw.status, time.Since(start))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.wrote = true
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer (SSE streams).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Hijack preserves WebSocket/HTTP upgrade support through the metrics wrapper.
func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		w.wrote = true
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("underlying ResponseWriter does not support hijacking")
}
