package llm

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm/cursorproto"
	"google.golang.org/protobuf/proto"
)

func TestCursorStreamText(t *testing.T) {
	srv, base := newCursorMockServer(t, cursorMockOpts{text: "hello cursor"})
	defer srv.Close()
	p, err := NewProvider(Config{
		Format:     FormatCursor,
		BaseURL:    base,
		APIKey:     testCursorOAuthJSON("access-abc", "refresh-xyz"),
		HTTPClient: srv.Client(),
		MaxRetries: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for ev, err := range p.Stream(context.Background(), CompletionRequest{
		Messages: []Message{UserText("hi")},
	}) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Type == SETextDelta {
			text.WriteString(ev.Text)
		}
	}
	if text.String() != "hello cursor" {
		t.Fatalf("text = %q", text.String())
	}
}

func TestCursorMCPToolRoundTrip(t *testing.T) {
	var appends atomic.Int32
	var execCalls atomic.Int32
	srv, base := newCursorMockServer(t, cursorMockOpts{
		execTool: true,
		appends:  &appends,
	})
	defer srv.Close()
	p, err := NewProvider(Config{
		Format:     FormatCursor,
		BaseURL:    base,
		APIKey:     testCursorOAuthJSON("access-tool", "refresh-tool"),
		HTTPClient: srv.Client(),
		MaxRetries: 0,
		CursorMCPExec: func(_ context.Context, _, name string, args []byte) (string, bool, error) {
			execCalls.Add(1)
			return fmt.Sprintf(`{"tool":%q,"args":%s}`, name, string(args)), false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for ev, err := range p.Stream(context.Background(), CompletionRequest{
		Messages: []Message{UserText("run tool")},
		Tools:    []ToolSchema{{Name: "demo_tool", InputSchema: map[string]any{"type": "object"}}},
	}) {
		if err != nil {
			t.Fatal(err)
		}
		_ = ev
	}
	if execCalls.Load() != 1 {
		t.Fatalf("exec calls = %d", execCalls.Load())
	}
	deadline := time.Now().Add(2 * time.Second)
	for appends.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if appends.Load() < 2 {
		t.Fatalf("bidi appends = %d, want run + exec", appends.Load())
	}
}

func TestCursorOAuthRefreshSingleflight(t *testing.T) {
	var refresh atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		refresh.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token":  testJWT(time.Now().Add(2 * time.Hour)),
			"refresh_token": "refresh-new",
		})
	})
	baseURL := "https://cursor.test"
	client := &http.Client{Transport: localRoundTripper{base: baseURL, handler: mux}}
	ts := &cursorTokenSource{
		cred: cursorOAuthCred{
			AccessToken:  testJWT(time.Now().Add(2 * time.Minute)),
			RefreshToken: "refresh-old",
			RawJSON:      testCursorOAuthJSON(testJWT(time.Now().Add(2*time.Minute)), "refresh-old"),
		},
		client: client,
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := ts.accessToken(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if refresh.Load() != 1 {
		t.Fatalf("refresh calls = %d, want 1", refresh.Load())
	}
}

func TestCursorRedactedHTTPError(t *testing.T) {
	err := classifyConnectHTTPError(401, []byte(`{"code":"unauthenticated","message":"Bearer abcdefghijklmnopqrst"}`))
	if strings.Contains(err.Error(), "abcdefghijklmnop") {
		t.Fatalf("leaked token: %v", err)
	}
	if !strings.Contains(err.Error(), "401") {
		t.Fatalf("missing status: %v", err)
	}
}

type onceGate struct {
	ch chan struct{}
	o  sync.Once
}

func (g *onceGate) wait() {
	<-g.ch
}

func (g *onceGate) open() {
	g.o.Do(func() {
		close(g.ch)
	})
}

type cursorMockOpts struct {
	text     string
	execTool bool
	appends  *atomic.Int32
}

type localRoundTripper struct {
	base    string
	handler http.Handler
}

func (l localRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = "https"
	req.URL.Host = strings.TrimPrefix(l.base, "https://")
	rec := httptest.NewRecorder()
	l.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func newCursorMockServer(t *testing.T, opts cursorMockOpts) (*httptest.Server, string) {
	t.Helper()
	var wroteRun atomic.Bool
	clientReady := onceGate{ch: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc(cursorRunSSEPath, func(w http.ResponseWriter, r *http.Request) {
		wroteRun.Store(true)
		w.Header().Set("Content-Type", "application/connect+proto")
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("no flusher")
		}
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		clientReady.wait()
		send := func(msg *cursorproto.AgentServerMessage) {
			b, err := proto.Marshal(msg)
			if err != nil {
				t.Fatal(err)
			}
			frame := frameConnectMessage(b, 0)
			_, _ = w.Write(frame)
			flusher.Flush()
		}
		if opts.text != "" {
			send(&cursorproto.AgentServerMessage{
				Message: &cursorproto.AgentServerMessage_InteractionUpdate{
					InteractionUpdate: &cursorproto.InteractionUpdate{
						Message: &cursorproto.InteractionUpdate_TextDelta{
							TextDelta: &cursorproto.TextDeltaUpdate{Text: opts.text},
						},
					},
				},
			})
		}
		if opts.execTool {
			send(&cursorproto.AgentServerMessage{
				Message: &cursorproto.AgentServerMessage_ExecServerMessage{
					ExecServerMessage: &cursorproto.ExecServerMessage{
						Id: 7,
						Message: &cursorproto.ExecServerMessage_McpArgs{
							McpArgs: &cursorproto.McpArgs{
								ToolName:    "demo_tool",
								ToolCallId:  "call-1",
								Name:        "demo_tool",
								Args:        map[string][]byte{"q": []byte(`"x"`)},
							},
						},
					},
				},
			})
		}
		send(&cursorproto.AgentServerMessage{
			Message: &cursorproto.AgentServerMessage_InteractionUpdate{
				InteractionUpdate: &cursorproto.InteractionUpdate{
					Message: &cursorproto.InteractionUpdate_TurnEnded{
						TurnEnded: &cursorproto.TurnEndedUpdate{InputTokens: proto.Int64(1), OutputTokens: proto.Int64(2)},
					},
				},
			},
		})
	})
	mux.HandleFunc(cursorBidiAppendPath, func(w http.ResponseWriter, r *http.Request) {
		if opts.appends != nil {
			opts.appends.Add(1)
		}
		_, _ = io.ReadAll(r.Body)
		clientReady.open()
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.Start()
	t.Cleanup(srv.Close)
	if !wroteRun.Load() {
		// defer until a test actually hits the server
	}
	return srv, srv.URL
}

func testCursorOAuthJSON(access, refresh string) string {
	b, _ := json.Marshal(map[string]string{
		"access_token":  access,
		"refresh_token": refresh,
	})
	return string(b)
}

func testJWT(exp time.Time) string {
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload, _ := json.Marshal(map[string]any{"exp": exp.Unix()})
	pay := base64.RawURLEncoding.EncodeToString(payload)
	return head + "." + pay + ".sig"
}

func TestCursorExecProtoRoundtrip(t *testing.T) {
	msg := &cursorproto.AgentServerMessage{
		Message: &cursorproto.AgentServerMessage_ExecServerMessage{
			ExecServerMessage: &cursorproto.ExecServerMessage{
				Id: 7,
				Message: &cursorproto.ExecServerMessage_McpArgs{
					McpArgs: &cursorproto.McpArgs{ToolName: "demo_tool", ToolCallId: "c1"},
				},
			},
		},
	}
	b, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	var out cursorproto.AgentServerMessage
	if err := proto.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.GetExecServerMessage().GetMcpArgs() == nil {
		t.Fatal("mcp args missing")
	}
}

func TestConnectFrameCodec(t *testing.T) {
	payload := []byte("payload")
	framed := frameConnectMessage(payload, 0)
	if len(framed) != connectHeaderBytes+len(payload) {
		t.Fatal("length")
	}
	if binary.BigEndian.Uint32(framed[1:5]) != uint32(len(payload)) {
		t.Fatal("length prefix")
	}
	dec := connectFrameDecoder{}
	frames := dec.append(framed)
	if len(frames) != 1 || string(frames[0].payload) != "payload" {
		t.Fatalf("frames %+v", frames)
	}
}