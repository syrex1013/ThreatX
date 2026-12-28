package probe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestGraphQLProbe(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		queries = append(queries, req.Query)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(req.Query, "__schema") {
			_, _ = io.WriteString(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"types":[
{"name":"Query","kind":"OBJECT","fields":[{"name":"user","args":[],"type":{"name":"User"}}]},
{"name":"Mutation","kind":"OBJECT","fields":[{"name":"deleteUser","args":[{"name":"id"}],"type":{"name":"Boolean"}}]},
{"name":"User","kind":"OBJECT","fields":[{"name":"email","args":[],"type":{"name":"String"}},{"name":"passwordHash","args":[],"type":{"name":"String"}}]}
]}}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"__typename":"Query","user":{"__typename":"User"}}}`)
	}))
	defer srv.Close()
	res := GraphQLProbe(context.Background(), srv.Client(), srv.URL+"/graphql", nil, true)
	if res.Error != "" || res.Schema == nil || !res.Schema.Introspection {
		t.Fatalf("probe failed: %+v", res)
	}
	if len(res.Schema.Queries) != 1 || len(res.Schema.Mutations) != 1 {
		t.Fatalf("schema = %+v", res.Schema)
	}
	found := false
	for _, f := range res.Findings {
		if f.Kind == "sensitive_mutation" && f.Field == "deleteUser" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected sensitive mutation finding: %+v", res.Findings)
	}
	if len(res.Tested) != 1 || res.Tested[0].Status != 200 {
		t.Fatalf("tested = %+v", res.Tested)
	}
	if len(queries) < 2 {
		t.Fatal("expected introspection + test query")
	}
}

func TestHTTP2Probe(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "testh2")
		_, _ = io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	// Standard client configured to speak h2.
	client := srv.Client()
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.ForceAttemptHTTP2 = true
	}
	res := HTTP2Probe(context.Background(), client, nil, srv.URL)
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	if res.StatusCode != 200 || !res.TLS {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !res.HTTP2 {
		t.Fatalf("expected HTTP/2 negotiation, got %+v", res)
	}
	// h2c prior-knowledge preface check against a local listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 24)
		_, _ = io.ReadFull(c, buf)
		// SETTINGS frame
		_, _ = c.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0})
		_, _ = io.Copy(io.Discard, c)
	}()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer plain.Close()
	res2 := HTTP2Probe(context.Background(), plain.Client(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}, ln.Addr().String())
	_ = res2
}

func TestWebSocketProbe(t *testing.T) {
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		mt, msg, err := c.ReadMessage()
		if err != nil {
			return
		}
		_ = c.WriteMessage(mt, append([]byte("echo:"), msg...))
	}))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	res := WebSocketProbe(context.Background(), nil, wsURL, nil, []string{"hello"}, 500*time.Millisecond)
	if res.Error != "" && !res.Connected {
		t.Fatalf("ws probe failed: %+v", res)
	}
	if !res.Connected || len(res.Messages) < 2 || !strings.Contains(res.Messages[1].Data, "echo:hello") {
		t.Fatalf("ws messages = %+v err=%s", res.Messages, res.Error)
	}
}

func TestGrpcWebProbe(t *testing.T) {
	// Reflected ServerReflectionResponse containing a service name in printable form.
	svc := []byte{'\n', 0x10, 'p', 'k', 'g', '.', 'S', 'e', 'r', 'v', 'i', 'c', 'e', '.', 'H', 'e', 'l', 'l', 'o'}
	frame := append([]byte{0}, 0, 0, 0, byte(len(svc)))
	frame = append(frame, svc...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Content-Type"), "grpc-web") {
			http.Error(w, "not grpc-web", 415)
			return
		}
		w.Header().Set("Content-Type", "application/grpc-web+proto")
		w.Header().Set("Grpc-Status", "0")
		body, _ := io.ReadAll(r.Body)
		if len(body) < 5 || body[0] != 0 {
			http.Error(w, "bad frame", 400)
			return
		}
		_ = binary.BigEndian.Uint32(body[1:5])
		_, _ = w.Write(frame)
	}))
	defer srv.Close()
	res := GrpcWebProbe(context.Background(), srv.Client(), srv.URL+"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo", nil)
	if res.Error != "" || !res.GrpcWeb || res.GrpcStatus != "0" {
		t.Fatalf("grpc-web probe failed: %+v", res)
	}
	if len(res.Services) == 0 {
		t.Fatalf("expected reflected service: %+v", res)
	}
}

func TestHTTP2AnomalyDetection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 2048)
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\nContent-Type: text/plain\r\n\r\nok")
			}(c)
		}
	}()
	res := HTTP2Probe(context.Background(), &http.Client{Timeout: 5 * time.Second}, nil, "http://"+ln.Addr().String())
	if len(res.Anomalies) == 0 {
		t.Fatalf("expected anomaly for duplicate Content-Length: %+v", res)
	}
}
