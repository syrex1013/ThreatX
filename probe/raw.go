package probe

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DialFunc opens one connection. Callers pass the task's target-gated dialer
// (intercept.PinnedDialer or a sandbox-scoped dialer), so this package never
// resolves or connects to a name itself.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// RawExchange is one request/response recorded off the wire. The raw prefix is
// kept so a report can show the exact bytes the server answered.
type RawExchange struct {
	Label      string `json:"label"`
	Status     int    `json:"status"`
	Raw        string `json:"raw"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	ReadBytes  int    `json:"read_bytes"`
	Ambiguous  bool   `json:"ambiguous,omitempty"`
	Error      string `json:"error,omitempty"`
	RequestSum string `json:"request_sha256"`
}

// maxRawRead bounds how much of one response is retained. A desync answer or a
// WAF block page fits well inside it; an endless stream does not hang the probe.
const maxRawRead = 32 << 10

// maxRawTotal bounds the whole probe so a chatty server cannot flood evidence.
const maxRawTotal = 256 << 10

// desyncCases are the request-line/header permutations a smuggling check tries
// against a baseline. Each case differs from the baseline only in framing, so a
// differing response is a framing disagreement rather than new content.
type desyncCase struct {
	label     string
	headers   []string // replaces Content-Length/Transfer-Encoding in the baseline
	ambiguous bool
}

func desyncCases() []desyncCase {
	return []desyncCase{
		{label: "baseline", headers: []string{"Content-Length: 4"}},
		{label: "cl.te", headers: []string{"Content-Length: 4", "Transfer-Encoding: chunked"}, ambiguous: true},
		{label: "te.cl", headers: []string{"Transfer-Encoding: chunked", "Content-Length: 4"}, ambiguous: true},
		{label: "te.obfuscated", headers: []string{"Transfer-Encoding: chunked", "Transfer-Encoding: x"}, ambiguous: true},
		{label: "cl.duplicate", headers: []string{"Content-Length: 4", "Content-Length: 5"}, ambiguous: true},
	}
}

// Desync compares a baseline request with its framing mutations. A baseline
// whose own response is unstable (a timeout or a 5xx) yields no verdict: the
// server's framed behaviour cannot be read from an unreliable answer.
//
// A mutated case that answers differently from the baseline is reported with
// both responses and a note that the difference alone is not proof of a
// smuggling primitive: the same difference can come from a WAF or a routing
// layer. Request bodies stay fixed at "test" so the only variable is framing.
func Desync(ctx context.Context, dial DialFunc, rawURL string) ([]RawExchange, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("desync: invalid URL %q: %w", rawURL, err)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("desync: URL %q has no host", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("desync: scheme %q is not http/https", u.Scheme)
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	path := u.RequestURI()
	if path == "" || path == "/" {
		path = "/"
	}
	hostHeader := u.Host

	out := make([]RawExchange, 0, len(desyncCases()))
	total := 0
	for _, c := range desyncCases() {
		if total >= maxRawTotal {
			break
		}
		var b strings.Builder
		fmt.Fprintf(&b, "POST %s HTTP/1.1\r\nHost: %s\r\n", path, hostHeader)
		for _, h := range c.headers {
			b.WriteString(h)
			b.WriteString("\r\n")
		}
		b.WriteString("Connection: close\r\n\r\n")
		b.WriteString("test")
		ex := sendRaw(ctx, dial, scheme, u.Hostname(), port, b.String())
		ex.Label = c.label
		ex.Ambiguous = c.ambiguous
		total += ex.ReadBytes
		out = append(out, ex)
	}
	return out, nil
}

// sendRaw opens one connection through dial, writes req, and reads up to
// maxRawRead before the server closes or the deadline passes.
func sendRaw(ctx context.Context, dial DialFunc, scheme, host, port, req string) RawExchange {
	ex := RawExchange{RequestSum: sha256Hex(req), Status: -1}
	addr := net.JoinHostPort(host, port)
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		ex.Error = err.Error()
		return ex
	}
	defer conn.Close()
	deadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			ex.Error = err.Error()
			return ex
		}
		conn = tlsConn
	}
	if _, err := io.WriteString(conn, req); err != nil {
		ex.Error = err.Error()
		return ex
	}
	// Read until the peer closes, the deadline passes, or the cap is reached.
	// A single Read can return a partial header or body, which would make two
	// identical answers normalize differently.
	var raw []byte
	tmp := make([]byte, 4096)
	for len(raw) < maxRawRead {
		want := len(tmp)
		if remain := maxRawRead - len(raw); remain < want {
			want = remain
		}
		n, rerr := conn.Read(tmp[:want])
		if n > 0 {
			raw = append(raw, tmp[:n]...)
		}
		if rerr != nil {
			var nerr net.Error
			switch {
			case errors.As(rerr, &nerr) && nerr.Timeout():
				ex.TimedOut = true
			case errors.Is(rerr, io.EOF) || strings.Contains(rerr.Error(), "closed"):
				// A normal end of a Connection: close response.
			case len(raw) == 0:
				ex.Error = rerr.Error()
			}
			break
		}
		if n == 0 {
			break
		}
	}
	ex.Raw = string(raw)
	ex.ReadBytes = len(raw)
	if len(raw) >= maxRawRead {
		ex.Truncated = true
	}
	ex.Status = parseStatus(ex.Raw)
	return ex
}

// parseStatus reads the status code of an HTTP/1.x response line, returning -1
// when the answer is not parseable as one (a bare TCP answer or a desynced
// stream), which is itself evidence.
func parseStatus(raw string) int {
	line, _, _ := strings.Cut(raw, "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return -1
	}
	code, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return -1
	}
	return code
}

// FramingDiffer reports the labels of the cases whose response differs from the
// baseline case by status or by a normalized body prefix. The baseline itself is
// excluded.
func FramingDiffer(ex []RawExchange) []string {
	var base *RawExchange
	for i := range ex {
		if ex[i].Label == "baseline" {
			base = &ex[i]
			break
		}
	}
	if base == nil || base.Status <= 0 {
		return nil
	}
	baseNorm := normalizeRaw(base.Raw)
	var out []string
	for i := range ex {
		e := &ex[i]
		if e.Label == "baseline" || e.Status <= 0 {
			continue
		}
		if e.Status != base.Status || normalizeRaw(e.Raw) != baseNorm {
			out = append(out, e.Label)
		}
	}
	sort.Strings(out)
	return out
}

// normalizeRaw drops the Date header and the body prefix so a per-second clock
// or a rotating token does not read as a framing difference.
func normalizeRaw(raw string) string {
	var b strings.Builder
	body := ""
	if head, rest, ok := strings.Cut(raw, "\r\n\r\n"); ok {
		body = rest
		raw = head
	}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(strings.ToLower(line), "date:") {
			continue
		}
		b.WriteString(strings.ToLower(line))
		b.WriteByte('\n')
	}
	b.WriteString(strings.ToLower(body))
	return b.String()
}

// Differential is the outcome of a baseline-versus-mutation comparison.
type Differential struct {
	Baseline RawExchange   `json:"baseline"`
	Mutated  []RawExchange `json:"mutated"`
	// Differing lists mutation labels whose response was less restricted than
	// the baseline (baseline blocked or failed, mutation got through with a
	// 2xx/3xx, or same-status body differs). Those are the only cases that can
	// read as a possible bypass signal — they are not proof: no command was
	// executed and no side effect was observed.
	Differing []string `json:"differing"`
	// Blocked lists mutation labels whose response was more restricted than
	// the baseline (baseline reached, mutation blocked or rejected). A WAF
	// answering 403 to an attack payload is the WAF working, not a bypass;
	// blocked cases are never reported as bypasses.
	Blocked []string `json:"blocked"`
	// Reflected lists mutation labels echoed back with an unchanged status:
	// reflection is not a bypass.
	Reflected []string `json:"reflected"`
	Note      string   `json:"note"`
}

// wafMutations are the payloads a WAF differential sends. Each is a classic
// blocked pattern; the comparison is against the benign baseline, so a changed
// status or body shows the request was treated differently, never that it
// bypassed anything.
var wafMutations = []struct {
	label   string
	payload string
}{
	{label: "sqli-quote", payload: "' OR 1=1-- -"},
	{label: "sqli-union", payload: "1 UNION SELECT NULL-- -"},
	{label: "xss-script", payload: "<script>alert(1)</script>"},
	{label: "path-traversal", payload: "../../../../etc/passwd"},
	{label: "command-injection", payload: "; id"},
}

// WAFDifferential sends one benign baseline and then each bounded mutation as
// the value of a query parameter, recording the answer to each. A change in
// status or normalized body is reported with its label; an echoed payload with
// an unchanged status is reported as reflection, not as a bypass. The caller
// decides what the difference means. The client must already carry the task's
// target gate and egress policy.
func WAFDifferential(ctx context.Context, client *http.Client, rawURL string) (Differential, error) {
	if client == nil {
		return Differential{}, fmt.Errorf("waf differential: nil http client")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return Differential{}, fmt.Errorf("waf differential: invalid URL %q: %w", rawURL, err)
	}
	if u.Hostname() == "" {
		return Differential{}, fmt.Errorf("waf differential: URL %q has no host", rawURL)
	}
	d := Differential{Note: "a changed answer is a difference to investigate, not a proven bypass; an echoed payload with an unchanged status is reflection"}
	d.Baseline = differentialRequest(ctx, client, u, "")
	if d.Baseline.Error != "" {
		return d, fmt.Errorf("waf differential baseline: %s", d.Baseline.Error)
	}
	baseNorm := normalizeRaw(d.Baseline.Raw)
	baseBlocked := d.Baseline.Status >= 400
	for _, m := range wafMutations {
		ex := differentialRequest(ctx, client, u, m.payload)
		ex.Label = m.label
		d.Mutated = append(d.Mutated, ex)
		switch {
		case ex.Error != "":
			continue
		case ex.Status == d.Baseline.Status && strings.Contains(ex.Raw, m.payload):
			d.Reflected = append(d.Reflected, m.label)
		case !baseBlocked && ex.Status >= 400:
			// Baseline reached the target; the mutation was blocked or
			// rejected. The WAF did its job — this is not a bypass.
			d.Blocked = append(d.Blocked, m.label)
		case baseBlocked && ex.Status < 400:
			// Baseline was turned away; the mutation got through with a
			// successful status. A possible bypass signal, not proof.
			d.Differing = append(d.Differing, m.label)
		case ex.Status != d.Baseline.Status || normalizeRaw(ex.Raw) != baseNorm:
			d.Differing = append(d.Differing, m.label)
		}
	}
	return d, nil
}

// differentialRequest sends one GET with the mutation as a query parameter
// `q` (empty = the benign baseline) and returns the normalized exchange.
func differentialRequest(ctx context.Context, client *http.Client, base *url.URL, payload string) RawExchange {
	ex := RawExchange{Label: "baseline", Status: -1}
	u := *base
	if payload != "" {
		q := u.Query()
		q.Set("q", payload)
		u.RawQuery = q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		ex.Error = err.Error()
		return ex
	}
	ex.RequestSum = sha256Hex(req.Method + " " + req.URL.String())
	resp, err := client.Do(req)
	if err != nil {
		ex.Error = err.Error()
		return ex
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxRawRead))
	ex.Status = resp.StatusCode
	ex.ReadBytes = len(data)
	// Keep the status and all response headers except Date so a WAF block page
	// that differs only by header or cookie is still visible after normalization.
	var b strings.Builder
	b.WriteString(resp.Status)
	b.WriteString("\r\n")
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if strings.EqualFold(k, "Date") {
			continue
		}
		for _, v := range resp.Header[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	b.WriteString("\r\n")
	b.WriteString(string(data))
	ex.Raw = b.String()
	return ex
}

// sha256Hex returns the hex digest of s, used to fingerprint a request without
// retaining its bytes.
func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}
