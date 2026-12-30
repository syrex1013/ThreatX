package probe

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAnalyzeFingerprintsWAFAndHoneypot(t *testing.T) {
	cf := Observation{
		Header: http.Header{"Server": {"cloudflare"}, "Cf-Ray": {"8f1c-SJC"}},
		Body:   "<html>cloudflare</html>",
	}
	ms := Analyze(cf)
	if len(ms) != 1 || ms[0].Vendor != "cloudflare" || ms[0].Kind != "waf" || ms[0].Confidence != "high" {
		t.Fatalf("cloudflare fingerprint = %+v", ms)
	}
	if m := Honeypot(Observation{Banner: "SSH-2.0-libssh_0.7.0"}); len(m) != 1 || m[0].Vendor != "emulated-ssh" {
		t.Fatalf("honeypot banner = %+v", m)
	}
	if m := Analyze(Observation{Body: "ordinary page"}); len(m) != 0 {
		t.Fatalf("plain page matched: %+v", m)
	}
}

func TestRaceDetectsDivergentRound(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The first request in each burst is serialized slower, the rest see it.
		if n.Add(1)%2 == 1 {
			time.Sleep(20 * time.Millisecond)
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte("loser"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("winner"))
	}))
	defer srv.Close()

	res, err := Race(context.Background(), srv.Client(), RaceRequest{Method: http.MethodGet, URL: srv.URL}, 2, 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Winner || len(res.Divergence) == 0 {
		t.Fatalf("race saw no divergence: %+v", res)
	}
	if len(res.Responses) != 8 {
		t.Fatalf("responses=%d want 8", len(res.Responses))
	}
}

func TestRaceClampsRoundsAndWidth(t *testing.T) {
	if got := clamp(100, 1, MaxRaceRounds); got != MaxRaceRounds {
		t.Fatalf("clamp rounds = %d", got)
	}
	if got := clamp(1, 2, MaxRaceWidth); got != 2 {
		t.Fatalf("clamp width = %d", got)
	}
}

func TestDesyncFlagsFramingDifference(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Transfer-Encoding") != "" && r.Header.Get("Content-Length") != "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("ambiguous"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	u := strings.TrimPrefix(srv.URL, "http://")
	host, port, _ := net.SplitHostPort(u)

	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		_ = host
		return d.DialContext(ctx, network, net.JoinHostPort(host, port))
	}
	ex, err := Desync(context.Background(), dial, srv.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	diff := FramingDiffer(ex)
	if len(diff) == 0 {
		t.Fatalf("no framing difference detected: %+v", ex)
	}
}

func TestDirProbeFiltersNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("admin page"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	out, err := DirProbe(context.Background(), srv.Client(), srv.URL, []string{"admin", "missing"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Path != "admin" {
		t.Fatalf("dir probe = %+v", out)
	}
}

func TestExpandCIDRRejectsOversized(t *testing.T) {
	ips, err := ExpandCIDR("192.168.0.0/30", 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 4 || ips[0] != "192.168.0.0" || ips[3] != "192.168.0.3" {
		t.Fatalf("expand = %v", ips)
	}
	if _, err := ExpandCIDR("10.0.0.0/8", 16); err == nil {
		t.Fatal("oversized CIDR was accepted")
	}
	if _, err := ExpandCIDR("not-a-cidr", 16); err == nil {
		t.Fatal("bad CIDR was accepted")
	}
}

func TestTCPProbeReadsBanner(t *testing.T) {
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
		_, _ = c.Write([]byte("SSH-2.0-test\r\n"))
		c.Close()
	}()
	addr := ln.Addr().(*net.TCPAddr)
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}
	res := TCPProbe(context.Background(), dial, "127.0.0.1", addr.Port, 2*time.Second)
	if !res.Open || res.Banner != "SSH-2.0-test" {
		t.Fatalf("tcp probe = %+v", res)
	}
}

func TestParseLoginForms(t *testing.T) {
	html := `<form action="/login" method="POST">
		<input type="hidden" name="csrf_token" value="x">
		<input type="text" name="username">
		<input type="password" name="password">
	</form>
	<form action="/search"><input name="q"></form>`
	forms := ParseLoginForms(html)
	if len(forms) != 1 {
		t.Fatalf("forms=%d want 1", len(forms))
	}
	f := forms[0]
	if f.Action != "/login" || f.Method != "POST" || f.UserField != "username" || f.PassField != "password" {
		t.Fatalf("parsed form = %+v", f)
	}
	if len(f.Csrf) != 1 || f.Csrf[0] != "csrf_token" {
		t.Fatalf("csrf = %+v", f.Csrf)
	}
}

func TestSSRFProbeHasSixteenBoundedTargets(t *testing.T) {
	if got := len(ssrfTargets()); got != 16 {
		t.Fatalf("ssrf targets = %d want 16", got)
	}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusOK)
		_, _ = rec.WriteString("metadata")
		return rec.Result(), nil
	})}
	out := SSRFProbe(context.Background(), client, ssrfTargets()[:2])
	if len(out) != 2 || out[0].Status != 200 || out[0].Snippet != "metadata" {
		t.Fatalf("ssrf probe = %+v", out)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRaceSendsBurstThroughBarrier(t *testing.T) {
	const width = 4
	arrived := make(chan struct{}, width)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	go func() {
		for range width {
			<-arrived
		}
		close(release)
	}()
	res, err := Race(context.Background(), srv.Client(), RaceRequest{URL: srv.URL}, 1, width, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Responses) != width {
		t.Fatalf("responses=%d want %d", len(res.Responses), width)
	}
	for _, r := range res.Responses {
		if r.Status != http.StatusOK || r.Error != "" {
			t.Fatalf("response = %+v", r)
		}
	}
}

func TestRaceAllFailedReturnsError(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}
	res, err := Race(context.Background(), client, RaceRequest{URL: "http://example.test/"}, 1, 2, nil)
	if err == nil || len(res.Responses) != 2 || res.Responses[0].Error == "" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestWAFDifferentialReflectionIsNotABypass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "UNION") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("blocked by waf"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("echo: " + q))
	}))
	defer srv.Close()
	d, err := WAFDifferential(context.Background(), srv.Client(), srv.URL+"/search")
	if err != nil {
		t.Fatal(err)
	}
	var reflected, differing, blocked bool
	for _, l := range d.Reflected {
		if l == "sqli-quote" {
			reflected = true
		}
	}
	for _, l := range d.Differing {
		if l == "sqli-union" {
			differing = true
		}
	}
	for _, l := range d.Blocked {
		if l == "sqli-union" {
			blocked = true
		}
	}
	if !reflected || differing || !blocked {
		t.Fatalf("reflected=%v differing=%v blocked=%v", d.Reflected, d.Differing, d.Blocked)
	}
	if strings.Contains(d.Note, "proven bypass") == false {
		t.Fatalf("note must avoid claiming a bypass: %q", d.Note)
	}
}

func TestSSRFProbeDoesNotFollowRedirects(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.Header().Set("Location", "http://169.254.169.254/latest/meta-data/")
		rec.WriteHeader(http.StatusFound)
		return rec.Result(), nil
	})}
	out := SSRFProbe(context.Background(), client, SSRFTargets()[:1])
	if len(out) != 1 || out[0].Status != http.StatusFound || out[0].Redirect == "" {
		t.Fatalf("out=%+v", out)
	}
}

func TestExpandCIDRWithinScope(t *testing.T) {
	ips, err := ExpandCIDRWithinScope("192.168.1.0/30", []string{"192.168.1.0/24"}, 8)
	if err != nil || len(ips) != 4 {
		t.Fatalf("ips=%v err=%v", ips, err)
	}
	if _, err := ExpandCIDRWithinScope("10.0.0.0/30", []string{"192.168.1.0/24"}, 8); err == nil {
		t.Fatal("out-of-scope CIDR accepted")
	}
	if _, err := ExpandCIDRWithinScope("192.168.1.0/30", nil, 8); err == nil {
		t.Fatal("empty scope accepted")
	}
}

func TestLoginCheckSubmitsHiddenCsrfValue(t *testing.T) {
	gotFormCh := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`<form action="/login" method="POST">
				<input type="hidden" name="csrf_token" value="tok-123">
				<input type="text" name="username">
				<input type="password" name="password">
			</form>`))
			return
		}
		_ = r.ParseForm()
		gotFormCh <- r.PostForm.Encode()
		w.Header().Set("Location", "/dashboard")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	forms := ParseLoginForms(string(body))
	if len(forms) != 1 || forms[0].HiddenValues["csrf_token"] != "tok-123" {
		t.Fatalf("forms=%+v", forms)
	}
	out := LoginCheck(context.Background(), srv.Client(), srv.URL+"/login", forms[0], "alice", "s3cret")
	if out.Error != "" {
		t.Fatalf("login check error: %s", out.Error)
	}
	gotForm := <-gotFormCh
	if !strings.Contains(gotForm, "csrf_token=tok-123") || !strings.Contains(gotForm, "username=alice") || !strings.Contains(gotForm, "password=s3cret") {
		t.Fatalf("submitted form = %q", gotForm)
	}
}

func TestDirProbeFiltersSoft404Wall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("admin page"))
		case "/missing-one", "/missing-two", "/missing-three":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("soft page"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	out, err := DirProbe(context.Background(), srv.Client(), srv.URL,
		[]string{"admin", "missing-one", "missing-two", "missing-three", "real-404"}, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Path != "admin" {
		t.Fatalf("soft-404 wall not filtered: %+v", out)
	}
}

func TestSSRFProbeNotes401OnBoundedTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("token required"))
	}))
	defer srv.Close()

	targets := []SSRFProbeTarget{{Label: "imds-like", URL: srv.URL}}
	res := SSRFProbe(context.Background(), srv.Client(), targets)
	if len(res) != 1 {
		t.Fatalf("results = %+v", res)
	}
	if res[0].Status != http.StatusUnauthorized || !strings.Contains(res[0].Note, "presence signal") {
		t.Fatalf("missing 401 note: %+v", res[0])
	}
}

func TestLoginCheckGETFormSendsQuery(t *testing.T) {
	gotQueryCh := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/page.html":
			_, _ = w.Write([]byte(`<form action="/login" method="get">
				<input type="text" name="user">
				<input type="password" name="pass">
			</form>`))
		case r.URL.Path == "/login":
			gotQueryCh <- r.URL.RawQuery
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/page.html")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	forms := ParseLoginForms(string(body))
	if len(forms) != 1 || forms[0].Method != "GET" {
		t.Fatalf("forms=%+v", forms)
	}
	out := LoginCheck(context.Background(), srv.Client(), srv.URL+"/page.html", forms[0], "alice", "s3cret")
	if out.Error != "" {
		t.Fatalf("login check error: %s", out.Error)
	}
	got := <-gotQueryCh
	if !strings.Contains(got, "user=alice") || !strings.Contains(got, "pass=s3cret") {
		t.Fatalf("GET query = %q", got)
	}
}
