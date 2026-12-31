package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStreamFrameErrorDetectsGatewayError(t *testing.T) {
	err := streamFrameError(`{"error":{"message":"[502]: fetch failed (cause: EHOSTUNREACH)","type":"server_error","code":"bad_gateway"}}`)
	if err == nil || !strings.Contains(err.Error(), "EHOSTUNREACH") {
		t.Fatalf("stream error frame not detected: %v", err)
	}
	if err := streamFrameError(`{"choices":[{"delta":{"content":"hi"}}]}`); err != nil {
		t.Fatalf("normal chunk misread as error: %v", err)
	}
	if err := streamFrameError(`{"error":null,"choices":[]}`); err != nil {
		t.Fatalf("null error misread as error: %v", err)
	}
}

// A gateway that answers 200 and then reports the upstream failure inside the SSE
// stream (`data: {"error": {...}}`) must surface as an error, not as an empty
// completion — otherwise the retry/failover layer never runs and the agent sees a
// thinking-only idle turn.
func TestStreamSurfacesInStreamErrorFrame(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-keepalive\",\"object\":\"chat.completion.chunk\",\"choices\":[]}\n\n"))
		_, _ = w.Write([]byte("data: {\"error\":{\"message\":\"[502]: fetch failed (cause: EHOSTUNREACH)\",\"type\":\"server_error\",\"code\":\"bad_gateway\"}}\n\n"))
	}))
	defer srv.Close()

	p := &openaiProvider{cfg: Config{
		Format:     FormatOpenAI,
		Model:      "m",
		APIKey:     "k",
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		MaxRetries: -1,
	}}
	req := CompletionRequest{Messages: []Message{UserText("hi")}}
	var gotErr error
	for _, err := range p.Stream(context.Background(), req) {
		if err != nil {
			gotErr = err
			break
		}
	}
	if gotErr == nil || !strings.Contains(gotErr.Error(), "EHOSTUNREACH") {
		t.Fatalf("expected in-stream gateway error to surface, got %v", gotErr)
	}
}
