package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// GraphQLSchema is the introspected schema summary.
type GraphQLSchema struct {
	QueryType     string             `json:"query_type,omitempty"`
	MutationType  string             `json:"mutation_type,omitempty"`
	Types         []GraphQLTypeInfo  `json:"types,omitempty"`
	Queries       []GraphQLFieldInfo `json:"queries,omitempty"`
	Mutations     []GraphQLFieldInfo `json:"mutations,omitempty"`
	Introspection bool               `json:"introspection"`
}

type GraphQLTypeInfo struct {
	Name   string   `json:"name"`
	Kind   string   `json:"kind"`
	Fields []string `json:"fields,omitempty"`
}
type GraphQLFieldInfo struct {
	Name string   `json:"name"`
	Args []string `json:"args,omitempty"`
}
type GraphQLFinding struct {
	Kind     string `json:"kind"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
	Field    string `json:"field,omitempty"`
}
type GraphQLResult struct {
	URL      string              `json:"url"`
	Status   int                 `json:"status"`
	Schema   *GraphQLSchema      `json:"schema,omitempty"`
	Findings []GraphQLFinding    `json:"findings,omitempty"`
	Tested   []GraphQLTestResult `json:"tested,omitempty"`
	Error    string              `json:"error,omitempty"`
}
type GraphQLTestResult struct {
	Query  string         `json:"query"`
	Status int            `json:"status"`
	Errors []string       `json:"errors,omitempty"`
	Data   map[string]any `json:"data,omitempty"`
}

type graphQLResponse struct {
	Data   map[string]any `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

const graphQLIntrospectionQuery = `query ThreatXIntrospect { __schema { queryType { name } mutationType { name } types { name kind fields { name args { name type { name kind ofType { name kind } } } } } } }`

// GraphQLProbe performs introspection and safe schema analysis. When execute is
// true it runs a minimal __typename selection for argument-free query fields.
func GraphQLProbe(ctx context.Context, client *http.Client, endpoint string, headers map[string]string, execute bool) GraphQLResult {
	res := GraphQLResult{URL: endpoint}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	status, body, hdr, err := graphQLPost(ctx, client, endpoint, graphQLIntrospectionQuery, headers, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Status = status
	if status != 200 {
		res.Findings = append(res.Findings, GraphQLFinding{Kind: "graphql_endpoint", Severity: "info", Detail: fmt.Sprintf("endpoint returned HTTP %d (%s)", status, hdr.Get("Content-Type"))})
	}
	var doc graphQLResponse
	_ = json.Unmarshal(body, &doc)
	if len(doc.Errors) > 0 && len(doc.Data) == 0 {
		res.Findings = append(res.Findings, GraphQLFinding{Kind: "introspection_disabled", Severity: "info", Detail: doc.Errors[0].Message})
		return res
	}
	schema := parseGraphQLSchema(doc.Data)
	res.Schema = &schema
	if !schema.Introspection {
		res.Findings = append(res.Findings, GraphQLFinding{Kind: "introspection_disabled", Severity: "info", Detail: "introspection returned no __schema object"})
		return res
	}
	res.Findings = append(res.Findings, GraphQLFinding{Kind: "introspection_enabled", Severity: "low", Detail: "GraphQL introspection is enabled; full schema is exposed"})
	for _, m := range schema.Mutations {
		low := strings.ToLower(m.Name)
		if containsAny(low, "delete", "admin", "role", "permission", "password", "token", "transfer", "refund") {
			res.Findings = append(res.Findings, GraphQLFinding{Kind: "sensitive_mutation", Severity: "medium", Field: m.Name, Detail: "sensitive mutation exposed to introspection: " + m.Name})
		}
	}
	for _, t := range schema.Types {
		low := strings.ToLower(t.Name)
		if containsAny(low, "admin", "secret", "token", "password", "user") && len(t.Fields) > 0 {
			var sensitive []string
			for _, f := range t.Fields {
				if containsAny(strings.ToLower(f), "password", "token", "secret", "email", "role", "admin", "internal") {
					sensitive = append(sensitive, f)
				}
			}
			if len(sensitive) > 0 {
				sort.Strings(sensitive)
				res.Findings = append(res.Findings, GraphQLFinding{Kind: "sensitive_schema_field", Severity: "medium", Field: t.Name, Detail: t.Name + " exposes fields: " + strings.Join(sensitive, ", ")})
			}
		}
	}
	if execute {
		// Run a minimal read-only query for argument-free query fields (bounded).
		count := 0
		for _, q := range schema.Queries {
			if len(q.Args) > 0 || count >= 5 || strings.HasPrefix(q.Name, "__") {
				continue
			}
			query := fmt.Sprintf("{ __typename %s { __typename } }", q.Name)
			st, b, _, err := graphQLPost(ctx, client, endpoint, query, headers, nil)
			tr := GraphQLTestResult{Query: query, Status: st}
			if err != nil {
				tr.Errors = []string{err.Error()}
			} else {
				var r graphQLResponse
				_ = json.Unmarshal(b, &r)
				for _, e := range r.Errors {
					tr.Errors = append(tr.Errors, e.Message)
				}
				tr.Data = r.Data
			}
			res.Tested = append(res.Tested, tr)
			count++
		}
	}
	return res
}

func graphQLPost(ctx context.Context, client *http.Client, endpoint, query string, headers map[string]string, variables map[string]any) (int, []byte, http.Header, error) {
	payload := map[string]any{"query": query}
	if len(variables) > 0 {
		payload["variables"] = variables
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, body, resp.Header, err
}

func parseGraphQLSchema(data map[string]any) GraphQLSchema {
	s := GraphQLSchema{}
	sch, _ := data["__schema"].(map[string]any)
	if sch == nil {
		return s
	}
	s.Introspection = true
	if qt, ok := sch["queryType"].(map[string]any); ok {
		s.QueryType, _ = qt["name"].(string)
	}
	if mt, ok := sch["mutationType"].(map[string]any); ok {
		s.MutationType, _ = mt["name"].(string)
	}
	types, _ := sch["types"].([]any)
	for _, tv := range types {
		tm, ok := tv.(map[string]any)
		if !ok {
			continue
		}
		ti := GraphQLTypeInfo{}
		ti.Name, _ = tm["name"].(string)
		ti.Kind, _ = tm["kind"].(string)
		var fields []GraphQLFieldInfo
		if fl, ok := tm["fields"].([]any); ok {
			for _, fv := range fl {
				fm, ok := fv.(map[string]any)
				if !ok {
					continue
				}
				fname, _ := fm["name"].(string)
				ti.Fields = append(ti.Fields, fname)
				fi := GraphQLFieldInfo{Name: fname}
				if args, ok := fm["args"].([]any); ok {
					for _, av := range args {
						if am, ok := av.(map[string]any); ok {
							if an, _ := am["name"].(string); an != "" {
								fi.Args = append(fi.Args, an)
							}
						}
					}
				}
				fields = append(fields, fi)
			}
			sort.Strings(ti.Fields)
		}
		s.Types = append(s.Types, ti)
		if ti.Name == s.QueryType {
			s.Queries = fields
		}
		if ti.Name == s.MutationType && s.MutationType != "" {
			s.Mutations = fields
		}
	}
	return s
}

// WSMessageResult is one sent/received WebSocket message.
type WSMessageResult struct {
	Direction string `json:"direction"`
	Type      int    `json:"type"`
	Data      string `json:"data"`
}
type WSResult struct {
	URL       string            `json:"url"`
	Connected bool              `json:"connected"`
	Status    int               `json:"status,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Messages  []WSMessageResult `json:"messages,omitempty"`
	Error     string            `json:"error,omitempty"`
	Finding   string            `json:"finding,omitempty"`
}

// WebSocketProbe opens a WebSocket, sends test messages and collects replies.
// dial may be nil; when provided it is used for scope-gated connections.
func WebSocketProbe(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), endpoint string, headers map[string]string, messages []string, wait time.Duration) WSResult {
	res := WSResult{URL: endpoint}
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" {
		res.Error = "invalid ws(s) URL"
		return res
	}
	if wait <= 0 {
		wait = 2 * time.Second
	}
	if wait > 15*time.Second {
		wait = 15 * time.Second
	}
	d := &websocket.Dialer{HandshakeTimeout: 10 * time.Second}
	if dial != nil {
		d.NetDialContext = func(c context.Context, network, addr string) (net.Conn, error) {
			return dial(c, network, addr)
		}
		d.NetDialTLSContext = func(c context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(c, network, addr)
			if err != nil {
				return nil, err
			}
			host, _, _ := net.SplitHostPort(addr)
			tc := tls.Client(conn, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
			if err := tc.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
			return tc, nil
		}
	}
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	conn, resp, err := d.DialContext(ctx, endpoint, h)
	if resp != nil {
		res.Status = resp.StatusCode
		res.Headers = map[string]string{}
		for k := range resp.Header {
			res.Headers[k] = resp.Header.Get(k)
		}
	}
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer conn.Close()
	res.Connected = true
	depth := 0
	// WSS/libwebsocket subprotocols are not assumed; connect to any offered.
	_ = depth
	for _, m := range messages {
		deadline := time.Now().Add(5 * time.Second)
		_ = conn.SetWriteDeadline(deadline)
		if err := conn.WriteMessage(websocket.TextMessage, []byte(m)); err != nil {
			res.Error = "write: " + err.Error()
			break
		}
		res.Messages = append(res.Messages, WSMessageResult{Direction: "sent", Type: websocket.TextMessage, Data: m})
		// Read until wait deadline; stop when at least one reply arrives or timeout.
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		for {
			mt, data, err := conn.ReadMessage()
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
					break
				}
				res.Error = "read: " + err.Error()
				goto done
			}
			text := string(data)
			if len(text) > 4000 {
				text = text[:4000]
			}
			res.Messages = append(res.Messages, WSMessageResult{Direction: "received", Type: mt, Data: text})
		}
	}
done:
	if res.Connected {
		res.Finding = "WebSocket upgrade succeeded; " + fmt.Sprintf("%d message(s) exchanged", len(res.Messages))
	}
	return res
}

// HTTP2Result reports HTTP/2/3 and gRPC-Web support plus parsing anomalies.
type HTTP2Result struct {
	URL        string   `json:"url"`
	TLS        bool     `json:"tls"`
	Protocol   string   `json:"protocol,omitempty"`
	HTTP2      bool     `json:"http2"`
	H2CUpgrade bool     `json:"h2c_upgrade"`
	H2CPreface bool     `json:"h2c_preface"`
	StatusCode int      `json:"status,omitempty"`
	Server     string   `json:"server,omitempty"`
	Anomalies  []string `json:"anomalies,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// HTTP2Probe checks ALPN HTTP/2, h2c upgrade / prior knowledge, and basic
// HTTP/2 response header anomalies through the supplied scope-gated client and
// dialer.
func HTTP2Probe(ctx context.Context, client *http.Client, dial func(context.Context, string, string) (net.Conn, error), endpoint string) HTTP2Result {
	res := HTTP2Result{URL: endpoint}
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		res.Error = "invalid http(s) URL"
		return res
	}
	res.TLS = u.Scheme == "https"
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	res.StatusCode = resp.StatusCode
	res.Server = resp.Header.Get("Server")
	res.Protocol = resp.Proto
	res.HTTP2 = resp.ProtoMajor == 2
	if res.HTTP2 {
		res.Anomalies = append(res.Anomalies, "info: endpoint negotiated HTTP/2 ("+resp.Proto+")")
	}
	// Header anomaly: conflicting Content-Length and Transfer-Encoding headers
	// are surfaced when talking directly; still report for HTTP/1 fallback.
	if len(resp.Header.Values("Content-Length")) > 1 || len(resp.Header.Values("Content-Type")) > 1 {
		res.Anomalies = append(res.Anomalies, "duplicate response header values (Content-Length/Content-Type)")
	}
	if resp.Header.Get("Content-Length") != "" && len(resp.TransferEncoding) > 0 {
		res.Anomalies = append(res.Anomalies, "both Content-Length and Transfer-Encoding present")
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Upgrade")), "h2c") || resp.StatusCode == 101 {
		res.H2CUpgrade = true
	}
	if dial == nil {
		return res
	}
	// h2c upgrade request over raw dial.
	if u.Scheme == "http" {
		if conn, err := dial(ctx, "tcp", u.Host); err == nil {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			reqText := "GET " + pathOrRoot(u) + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n"
			_, _ = io.WriteString(conn, reqText)
			br := bufio.NewReader(conn)
			if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet}); err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusSwitchingProtocols || strings.EqualFold(resp.Header.Get("Upgrade"), "h2c") {
					res.H2CUpgrade = true
					res.Anomalies = append(res.Anomalies, "h2c upgrade accepted (HTTP 101)")
				}
			}
			conn.Close()
		}
		// h2c prior-knowledge preface.
		if conn, err := dial(ctx, "tcp", u.Host); err == nil {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			preface := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
			settings := []byte{0, 0, 0, 4, 0, 0, 0, 0, 0}
			_, _ = conn.Write(append([]byte(preface), settings...))
			buf := make([]byte, 9)
			if n, _ := io.ReadFull(conn, buf); n == 9 && buf[3] == 4 {
				res.H2CPreface = true
				res.Anomalies = append(res.Anomalies, "h2c prior-knowledge preface answered with SETTINGS")
			}
			conn.Close()
		}
	}
	if strings.Contains(strings.ToLower(string(body)), "http/3") || strings.Contains(strings.ToLower(resp.Header.Get("Alt-Svc")), "h3") {
		res.Anomalies = append(res.Anomalies, "HTTP/3 advertised via Alt-Svc")
	}
	return res
}

func pathOrRoot(u *url.URL) string {
	if u == nil || u.RequestURI() == "" {
		return "/"
	}
	return u.RequestURI()
}

// GrpcWebResult reports gRPC-Web reflection/health probing through HTTP.
type GrpcWebResult struct {
	URL          string   `json:"url"`
	Status       int      `json:"status"`
	ContentType  string   `json:"content_type,omitempty"`
	GrpcStatus   string   `json:"grpc_status,omitempty"`
	GrpcMessage  string   `json:"grpc_message,omitempty"`
	GrpcWeb      bool     `json:"grpc_web"`
	Reflected    bool     `json:"reflected"`
	Services     []string `json:"services,omitempty"`
	ResponseSize int      `json:"response_size,omitempty"`
	BodyPreview  string   `json:"body_preview,omitempty"`
	Error        string   `json:"error,omitempty"`
}

// grpcWebFrame builds a length-prefixed gRPC-Web message frame.
func grpcWebFrame(payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = 0
	out[1] = byte(len(payload) >> 24)
	out[2] = byte(len(payload) >> 16)
	out[3] = byte(len(payload) >> 8)
	out[4] = byte(len(payload))
	copy(out[5:], payload)
	return out
}

// GrpcWebProbe sends a gRPC-Web ServerReflectionRequest (list_services) and
// reports whether the endpoint speaks gRPC-Web and reflects services.
func GrpcWebProbe(ctx context.Context, client *http.Client, endpoint string, headers map[string]string) GrpcWebResult {
	res := GrpcWebResult{URL: endpoint}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		res.Error = "invalid http(s) URL"
		return res
	}
	// ServerReflectionRequest{ list_services: "" } = field 7, length-delimited, empty.
	payload := []byte{0x3a, 0x00}
	body := grpcWebFrame(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Content-Type", "application/grpc-web+proto")
	req.Header.Set("X-Grpc-Web", "1")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Accept", "application/grpc-web+proto")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		// Fall back to a health-check request path when reflection path isn't supplied.
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	res.Status = resp.StatusCode
	res.ContentType = resp.Header.Get("Content-Type")
	res.GrpcStatus = resp.Header.Get("Grpc-Status")
	res.GrpcMessage = resp.Header.Get("Grpc-Message")
	res.GrpcWeb = strings.Contains(strings.ToLower(res.ContentType), "grpc-web") || res.GrpcStatus != ""
	res.ResponseSize = len(raw)
	if len(raw) > 0 {
		res.BodyPreview = previewBytes(raw, 400)
	}
	// Find trailers encoded in the body (grpc-status/grpc-message lines) or
	// extract printable service names from reflected bytes.
	if res.GrpcStatus == "0" && len(raw) >= 5 && raw[0] == 0 {
		// unary/stream frame present; decode printable ASCII strings.
		services := extractPrintableServices(raw[5:])
		if len(services) > 0 {
			res.Services = services
			res.Reflected = true
		}
	}
	if res.GrpcStatus == "0" && res.ResponseSize > 0 && !res.Reflected {
		res.Reflected = true
	}
	return res
}

func previewBytes(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return base64.StdEncoding.EncodeToString(b)
}

func extractPrintableServices(b []byte) []string {
	var out []string
	var cur []byte
	flush := func() {
		if len(cur) >= 3 {
			s := strings.TrimSpace(string(cur))
			if strings.Contains(s, ".") {
				out = append(out, s)
			}
		}
		cur = cur[:0]
	}
	for _, c := range b {
		if c >= 32 && c < 127 {
			cur = append(cur, c)
		} else {
			flush()
		}
	}
	flush()
	sort.Strings(out)
	return out
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// WSURL validates and normalizes ws(s) URLs.
func WSURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" {
		return "", errors.New("ws_probe: valid ws:// or wss:// URL required")
	}
	return u.String(), nil
}
