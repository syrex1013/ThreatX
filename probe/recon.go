package probe

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SSRFProbeTarget is one bounded probe destination for ssrf_probe. For
// header-injection mode, Header names the header and Payload carries the
// injected destination; Payload is unused otherwise.
type SSRFProbeTarget struct {
	Label   string `json:"label"`
	URL     string `json:"url"`
	Method  string `json:"method,omitempty"`
	Header  string `json:"header,omitempty"`
	Payload string `json:"payload,omitempty"`
}

// ssrfTargets is the fixed, bounded set of destinations an SSRF probe may hit.
// Every entry is either loopback, a private range, or a cloud metadata
// endpoint; the task's egress policy still decides whether a request is
// permitted, so this list never widens scope on its own.
func ssrfTargets() []SSRFProbeTarget {
	return []SSRFProbeTarget{
		{Label: "loopback-127.0.0.1", URL: "http://127.0.0.1/"},
		{Label: "loopback-localhost", URL: "http://localhost/"},
		{Label: "loopback-ipv6", URL: "http://[::1]/"},
		{Label: "loopback-0.0.0.0", URL: "http://0.0.0.0/"},
		{Label: "aws-imds", URL: "http://169.254.169.254/latest/meta-data/"},
		{Label: "aws-imds-token", URL: "http://169.254.169.254/latest/api/token", Method: http.MethodPut},
		{Label: "gcp-metadata", URL: "http://metadata.google.internal/computeMetadata/v1/", Header: "Metadata-Flavor", Payload: "Google"},
		{Label: "azure-imds", URL: "http://169.254.169.254/metadata/instance?api-version=2021-02-01", Header: "Metadata", Payload: "true"},
		{Label: "alibaba-imds", URL: "http://100.100.100.200/latest/meta-data/"},
		{Label: "aws-ecs-task", URL: "http://169.254.170.2/v2/credentials"},
		{Label: "private-10", URL: "http://10.0.0.1/"},
		{Label: "private-192.168", URL: "http://192.168.0.1/"},
		{Label: "private-172.16", URL: "http://172.16.0.1/"},
		{Label: "loopback-ssh", URL: "http://127.0.0.1:22/"},
		{Label: "loopback-redis", URL: "http://127.0.0.1:6379/"},
		{Label: "ipv6-metadata", URL: "http://[fd00:ec2::254]/latest/meta-data/"},
	}
}

// SSRFProbeResult is the outcome of one bounded SSRF probe request.
type SSRFProbeResult struct {
	Label    string `json:"label"`
	URL      string `json:"url"`
	Status   int    `json:"status"`
	Size     int    `json:"size"`
	Snippet  string `json:"snippet,omitempty"`
	Error    string `json:"error,omitempty"`
	Redirect string `json:"redirect,omitempty"`
	Note     string `json:"note,omitempty"`
}

// SSRFTargets returns a copy of the fixed 16-target SSRF probe set.
func SSRFTargets() []SSRFProbeTarget {
	src := ssrfTargets()
	out := make([]SSRFProbeTarget, len(src))
	copy(out, src)
	return out
}

// SSRFProbe issues one request per fixed target, without following redirects
// (so a redirect cannot walk the client into an unscoped host), and returns the
// status/size/first bytes of each. A non-error 2xx answer is the signal to
// investigate; the response body is truncated so it cannot flood evidence.
func SSRFProbe(ctx context.Context, client *http.Client, targets []SSRFProbeTarget) []SSRFProbeResult {
	if len(targets) == 0 {
		targets = ssrfTargets()
	}
	if len(targets) > 32 {
		targets = targets[:32]
	}
	if client != nil {
		// Force the no-redirect policy at the probe boundary so a caller that
		// passed a default client cannot be walked to an unscoped host.
		noRedirect := *client
		noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &noRedirect
	}
	// Run the bounded fixed probe set concurrently with a short per-target
	// timeout so unreachable private/metadata ranges cannot stall a call for
	// minutes (the whole probe is capped at ssrfProbeTimeout).
	results := make([]SSRFProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		if client == nil {
			results[i] = SSRFProbeResult{Label: t.Label, URL: t.URL, Status: -1, Error: "nil http client"}
			continue
		}
		wg.Add(1)
		go func(i int, target SSRFProbeTarget) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, ssrfProbeTimeout)
			defer cancel()
			results[i] = ssrfOne(pctx, client, target)
		}(i, t)
	}
	wg.Wait()
	return results
}

const ssrfProbeTimeout = 3 * time.Second

// SSRFInjectTargets builds one bounded probe request per internal destination
// with the destination placed either into param (query) or header of base URL.
// It never issues requests on its own and never widens the destination set.
func SSRFInjectTargets(baseURL, param, header, method string) ([]SSRFProbeTarget, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("base_url must be an http(s) URL, got %q", baseURL)
	}
	if method == "" {
		method = http.MethodGet
	}
	switch {
	case param != "" && header != "":
		return nil, fmt.Errorf("use param or header, not both")
	case param != "":
		q := u.Query()
		var out []SSRFProbeTarget
		for _, d := range ssrfTargets() {
			q.Set(param, d.URL)
			u2 := *u
			u2.RawQuery = q.Encode()
			out = append(out, SSRFProbeTarget{Label: d.Label, URL: u2.String(), Method: method})
		}
		return out, nil
	case header != "":
		var out []SSRFProbeTarget
		for _, d := range ssrfTargets() {
			out = append(out, SSRFProbeTarget{Label: d.Label, URL: u.String(), Method: method, Header: header, Payload: d.URL})
		}
		return out, nil
	default:
		return nil, fmt.Errorf("base_url requires param or header")
	}
}

func ssrfOne(ctx context.Context, client *http.Client, t SSRFProbeTarget) SSRFProbeResult {
	r := SSRFProbeResult{Label: t.Label, URL: t.URL, Status: -1}
	method := t.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, t.URL, nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if t.Header != "" {
		req.Header.Set(t.Header, t.Payload)
	}
	resp, err := client.Do(req)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	r.Status, r.Size = resp.StatusCode, len(data)
	r.Snippet = strings.TrimSpace(string(data))
	if loc := resp.Header.Get("Location"); loc != "" {
		r.Redirect = loc
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed:
		r.Note = fmt.Sprintf("endpoint answered %d: reachable, challenge present (presence signal, not a bypass)", resp.StatusCode)
	}
	return r
}

// DirResult is one directory-probe candidate and its answer.
type DirResult struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	Size   int    `json:"size"`
	Hash   string `json:"hash"`
	Error  string `json:"error,omitempty"`
}

// DefaultDirWords is the bounded built-in wordlist (no external file needed).
var DefaultDirWords = []string{
	"admin", "api", "login", "logout", "robots.txt", ".git/HEAD", ".env",
	"backup", "config", "backup.zip", "uploads", "static", "health", "status",
	"debug", "actuator", "swagger", "swagger.json", "openapi.json", "v1",
}

// DirProbe requests base+word for each bounded word, in parallel with a
// concurrency cap, and returns only answers that are not 404 and not part of
// an identical non-404 response wall (soft-404: two or more words with the
// same status, size and body hash). The client must be scope-gated.
func DirProbe(ctx context.Context, client *http.Client, baseURL string, words []string, concurrency int) ([]DirResult, error) {
	if client == nil {
		return nil, fmt.Errorf("dir probe: nil http client")
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("dir probe: invalid base URL %q", baseURL)
	}
	if len(words) == 0 {
		words = DefaultDirWords
	}
	if len(words) > 200 {
		words = words[:200]
	}
	concurrency = clamp(concurrency, 1, 16)

	results := make([]DirResult, len(words))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, w := range words {
		wg.Add(1)
		go func(i int, w string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = dirOne(ctx, client, strings.TrimRight(baseURL, "/")+"/"+strings.TrimLeft(w, "/"), w)
		}(i, w)
	}
	wg.Wait()

	// Soft-404 filter: a run where two or more words get the exact same
	// non-404 response (status, size, body hash) is an identical-page wall,
	// not real content. Plain 404s stay filtered, as before.
	type fingerKey struct {
		status int
		size   int
		hash   string
	}
	groups := map[fingerKey]int{}
	for _, r := range results {
		if r.Error != "" || r.Status != http.StatusOK {
			continue
		}
		groups[fingerKey{r.Status, r.Size, r.Hash}]++
	}

	out := make([]DirResult, 0, len(results))
	for _, r := range results {
		if r.Error != "" || r.Status == http.StatusNotFound {
			continue
		}
		if k := (fingerKey{r.Status, r.Size, r.Hash}); groups[k] >= 2 {
			continue
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func dirOne(ctx context.Context, client *http.Client, full, path string) DirResult {
	r := DirResult{Path: path, Status: -1}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, full, nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	resp, err := client.Do(req)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	r.Status, r.Size = resp.StatusCode, len(data)
	r.Hash = sha256Hex(string(data))
	return r
}

// ExpandCIDR expands one CIDR into individual addresses, bounded by maxHosts.
// A prefix larger than maxHosts (including a non-v4-mappable range) returns an
// error rather than allocating unbounded memory. It never leaves the given
// prefix, so an operator-approved CIDR cannot be widened by this call.
func ExpandCIDR(cidr string, maxHosts int) ([]string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return nil, fmt.Errorf("expand cidr: %q: %w", cidr, err)
	}
	if !p.Addr().Is4() {
		return nil, fmt.Errorf("expand cidr: %q is not IPv4", cidr)
	}
	if maxHosts <= 0 {
		maxHosts = 1024
	}
	bits := p.Bits()
	total := 1 << (32 - bits)
	if total > maxHosts {
		return nil, fmt.Errorf("expand cidr: %q has %d addresses, limit %d", cidr, total, maxHosts)
	}
	out := make([]string, 0, total)
	for a := p.Masked().Addr(); p.Contains(a); a = a.Next() {
		out = append(out, a.String())
	}
	return out, nil
}

// ExpandCIDRWithinScope expands cidr only when the whole prefix is contained in
// at least one operator-approved prefix. An empty allowlist fails closed.
func ExpandCIDRWithinScope(cidr string, approved []string, maxHosts int) ([]string, error) {
	if len(approved) == 0 {
		return nil, fmt.Errorf("expand cidr: no approved scope CIDRs")
	}
	req, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return nil, fmt.Errorf("expand cidr: %q: %w", cidr, err)
	}
	if !req.Addr().Is4() {
		return nil, fmt.Errorf("expand cidr: %q is not IPv4", cidr)
	}
	covered := false
	for _, raw := range approved {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		var allow netip.Prefix
		if strings.Contains(raw, "/") {
			p, perr := netip.ParsePrefix(raw)
			if perr != nil || !p.Addr().Is4() {
				continue
			}
			allow = p.Masked()
		} else {
			a, aerr := netip.ParseAddr(raw)
			if aerr != nil || !a.Is4() {
				continue
			}
			allow = netip.PrefixFrom(a, 32)
		}
		reqMasked := req.Masked()
		if allow.Bits() <= reqMasked.Bits() && allow.Contains(reqMasked.Addr()) {
			covered = true
			break
		}
	}
	if !covered {
		return nil, fmt.Errorf("expand cidr: %q is outside the approved scope", cidr)
	}
	return ExpandCIDR(cidr, maxHosts)
}

// TCPProbeResult is one TCP connect check.
type TCPProbeResult struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Open   bool   `json:"open"`
	Banner string `json:"banner,omitempty"`
	Error  string `json:"error,omitempty"`
	Millis int64  `json:"millis"`
}

// TCPProbe dials host:port through dial with a bounded timeout, captures an
// optional banner (bounded to 1 KiB), and reports whether the port opened. It
// never reads more than one read's worth of banner and never sends data, so it
// is a pure liveness check.
func TCPProbe(ctx context.Context, dial DialFunc, host string, port int, timeout time.Duration) TCPProbeResult {
	r := TCPProbeResult{Host: host, Port: port}
	if dial == nil {
		r.Error = "nil dialer"
		return r
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	conn, err := dial(cctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	r.Millis = time.Since(start).Milliseconds()
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer conn.Close()
	r.Open = true
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1024)
	if n, err := conn.Read(buf); n > 0 {
		r.Banner = strings.TrimRight(string(buf[:n]), "\r\n")
	} else if err != nil {
		var nerr net.Error
		if !errors.As(err, &nerr) || !nerr.Timeout() {
			// A server that closes immediately is still open; no banner.
		}
	}
	return r
}

// LoginForm is one HTML form that carries a password field.
type LoginForm struct {
	Action       string            `json:"action"`
	Method       string            `json:"method"`
	Fields       map[string]string `json:"fields"` // name -> type
	Csrf         []string          `json:"csrf"`   // hidden field names to carry
	HiddenValues map[string]string `json:"hidden_values,omitempty"`
	UserField    string            `json:"user_field"`
	PassField    string            `json:"pass_field"`
}

var (
	formRe   = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	actionRe = regexp.MustCompile(`(?is)\baction\s*=\s*["']([^"']*)["']`)
	methodRe = regexp.MustCompile(`(?is)\bmethod\s*=\s*["']([^"']*)["']`)
	inputRe  = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	nameRe   = regexp.MustCompile(`(?is)\bname\s*=\s*["']([^"']+)["']`)
	typeRe   = regexp.MustCompile(`(?is)\btype\s*=\s*["']([^"']*)["']`)
	valueRe  = regexp.MustCompile(`(?is)\bvalue\s*=\s*["']([^"']*)["']`)
)

// ParseLoginForms extracts the forms that contain a password input, with their
// action, method, field names/types and hidden CSRF fields. It only parses
// markup a caller already fetched; it sends nothing.
func ParseLoginForms(htmlSrc string) []LoginForm {
	var out []LoginForm
	for _, rawForm := range formRe.FindAllString(htmlSrc, -1) {
		f := LoginForm{Method: "GET", Fields: map[string]string{}, HiddenValues: map[string]string{}}
		if m := actionRe.FindStringSubmatch(rawForm); len(m) == 2 {
			f.Action = m[1]
		}
		if m := methodRe.FindStringSubmatch(rawForm); len(m) == 2 {
			f.Method = strings.ToUpper(strings.TrimSpace(m[1]))
		}
		hasPass := false
		for _, tag := range inputRe.FindAllString(rawForm, -1) {
			nm, ok := submatch(nameRe, tag)
			if !ok || nm == "" {
				continue
			}
			typ := strings.ToLower(submatchOr(typeRe, tag, "text"))
			f.Fields[nm] = typ
			switch typ {
			case "password":
				hasPass = true
				f.PassField = nm
			case "hidden":
				f.Csrf = append(f.Csrf, nm)
				if v, ok := submatch(valueRe, tag); ok {
					f.HiddenValues[nm] = html.UnescapeString(v)
				}
			case "text", "email":
				if f.UserField == "" {
					f.UserField = nm
				}
			}
		}
		if hasPass {
			sort.Strings(f.Csrf)
			out = append(out, f)
		}
	}
	return out
}

func submatch(re *regexp.Regexp, s string) (string, bool) {
	m := re.FindStringSubmatch(s)
	if len(m) < 2 {
		return "", false
	}
	return m[1], true
}

func submatchOr(re *regexp.Regexp, s, def string) string {
	if v, ok := submatch(re, s); ok && v != "" {
		return v
	}
	return def
}

// LoginOutcome is the recorded result of one submitted login form.
type LoginOutcome struct {
	Form     LoginForm `json:"form"`
	Status   int       `json:"status"`
	Location string    `json:"location,omitempty"`
	BodyHash string    `json:"body_hash"`
	Success  bool      `json:"success"`
	Error    string    `json:"error,omitempty"`
}

// LoginCheck submits one credential pair to a parsed login form and reports
// the response. Success is a guess by the caller's criterion (status/location
// change); this function never claims a login succeeded on its own.
func LoginCheck(ctx context.Context, client *http.Client, pageURL string, form LoginForm, user, pass string) LoginOutcome {
	out := LoginOutcome{Form: form, Status: -1}
	action := form.Action
	if strings.TrimSpace(action) == "" {
		action = pageURL
	}
	target, err := resolveFormAction(pageURL, action)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	vals := url.Values{}
	for _, c := range form.Csrf {
		vals.Set(c, form.HiddenValues[c])
	}
	if form.UserField != "" {
		vals.Set(form.UserField, user)
	}
	if form.PassField != "" {
		vals.Set(form.PassField, pass)
	}
	method := form.Method
	if method == "" {
		method = http.MethodPost
	}
	var req *http.Request
	if method == http.MethodGet {
		// GET forms carry values in the query string; a body is discarded by
		// nearly every server.
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		req, err = http.NewRequestWithContext(ctx, method, target+sep+vals.Encode(), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, target, strings.NewReader(vals.Encode()))
	}
	if err != nil {
		out.Error = err.Error()
		return out
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	out.Status, out.Location = resp.StatusCode, resp.Header.Get("Location")
	out.BodyHash = sha256Hex(string(data))
	return out
}

func resolveFormAction(pageURL, action string) (string, error) {
	base, err := url.Parse(pageURL)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(strings.TrimSpace(action))
	if err != nil {
		return "", err
	}
	return base.ResolveReference(ref).String(), nil
}
