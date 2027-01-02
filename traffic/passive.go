package traffic

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// PassiveExchange is one captured request/response handed to the deterministic
// proxy analyzers. Bodies are capped by the caller.
type PassiveExchange struct {
	Method          string
	URL             string
	Host            string
	RequestHeaders  http.Header
	RequestBody     []byte
	ResponseStatus  int
	ResponseHeaders http.Header
	ResponseBody    []byte
}

// PassiveTrigger is one deterministic, zero-token attack-surface signal found
// while recording traffic. The server turns high-priority triggers into
// exploration intents.
type PassiveTrigger struct {
	Class       string `json:"class"` // idor | ssrf | open_redirect | mass_assignment | cors | jwt | reflection | second_order
	Severity    string `json:"severity"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Param       string `json:"param,omitempty"`
	Value       string `json:"value,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Confidence  string `json:"confidence,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

var (
	passiveNumericIDRe = regexp.MustCompile(`^\d{1,18}$`)
	passiveUUIDRe      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	passiveHexIDRe     = regexp.MustCompile(`^[0-9a-fA-F]{8,64}$`)
	passiveSlugRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{5,80}$`)
)

var (
	passiveSSRFParams = map[string]bool{
		"url": true, "uri": true, "link": true, "callback": true, "webhook": true,
		"image": true, "image_url": true, "imageurl": true, "avatar": true, "file": true,
		"file_url": true, "fetch": true, "proxy": true, "target": true, "dest": true,
		"destination": true, "host": true, "source": true, "src": true, "endpoint": true,
	}
	passiveRedirectParams = map[string]bool{
		"next": true, "redirect": true, "redirect_uri": true, "redirect_url": true,
		"redirecturl": true, "return": true, "return_url": true, "returnurl": true,
		"continue": true, "goto": true, "back": true, "forward": true, "r": true,
	}
	passiveMassAssignKeys = map[string]bool{
		"role": true, "roles": true, "isadmin": true, "is_admin": true, "admin": true,
		"tier": true, "plan": true, "balance": true, "credits": true, "permission": true,
		"permissions": true, "verified": true, "email_verified": true, "emailverified": true,
		"userid": true, "user_id": true, "ownerid": true, "owner_id": true,
		"orgid": true, "org_id": true, "tenantid": true, "tenant_id": true,
	}
)

// AnalyzeExchange runs the deterministic passive detectors over one exchange.
// Pure function for tests; the proxy calls it asynchronously off the write path.
func AnalyzeExchange(ex PassiveExchange) []PassiveTrigger {
	var out []PassiveTrigger
	u, err := url.Parse(ex.URL)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	path := u.Path
	if path == "" {
		path = "/"
	}
	auth := ex.RequestHeaders.Get("Authorization") != "" || ex.RequestHeaders.Get("Cookie") != ""
	reqBody := string(ex.RequestBody)
	respBody := string(ex.ResponseBody)
	respHeaders := ex.ResponseHeaders
	method := strings.ToUpper(strings.TrimSpace(ex.Method))
	if method == "" {
		method = "GET"
	}
	fp := func(class, param, value string) string {
		return class + "|" + method + "|" + host + "|" + path + "|" + param + "|" + value
	}
	add := func(t PassiveTrigger) {
		if len(out) >= 16 {
			return
		}
		t.Host, t.Method, t.URL = host, method, ex.URL
		if t.Confidence == "" {
			t.Confidence = "medium"
		}
		t.Fingerprint = fp(t.Class, t.Param, t.Value)
		out = append(out, t)
	}

	// Collect query values and JSON body fields.
	query := u.Query()
	jsonBody := map[string]any{}
	if strings.HasPrefix(strings.TrimSpace(reqBody), "{") {
		_ = json.Unmarshal([]byte(reqBody), &jsonBody)
	}
	// IDOR/BOLA: numeric/UUID/hex identifiers in authenticated requests.
	if auth {
		for i, seg := range strings.Split(strings.Trim(path, "/"), "/") {
			if seg == "" {
				continue
			}
			if passiveNumericIDRe.MatchString(seg) || passiveUUIDRe.MatchString(seg) || passiveHexIDRe.MatchString(seg) {
				add(PassiveTrigger{Class: "idor", Severity: "high", Param: "path_segment_" + itoa(i), Value: seg,
					Evidence: "identifier in authenticated path; test cross-tenant/cross-user access", Confidence: "medium"})
				break
			}
		}
		for k, vs := range query {
			for _, v := range vs {
				if passiveNumericIDRe.MatchString(v) || passiveUUIDRe.MatchString(v) || passiveHexIDRe.MatchString(v) {
					add(PassiveTrigger{Class: "idor", Severity: "high", Param: k, Value: v,
						Evidence: "identifier in authenticated query; test cross-tenant/cross-user access"})
					break
				}
			}
		}
		for k, v := range jsonBody {
			ls := strings.ToLower(k)
			if !strings.HasSuffix(ls, "id") && !strings.HasSuffix(ls, "_id") && ls != "uuid" && ls != "slug" {
				continue
			}
			if s, ok := v.(string); ok && (passiveNumericIDRe.MatchString(s) || passiveUUIDRe.MatchString(s) || passiveSlugRe.MatchString(s)) {
				add(PassiveTrigger{Class: "idor", Severity: "high", Param: k, Value: s,
					Evidence: "identifier in authenticated JSON body; test cross-tenant/cross-user access"})
			} else if n, ok := v.(float64); ok && n == float64(int64(n)) {
				add(PassiveTrigger{Class: "idor", Severity: "high", Param: k, Value: itoa(int(n)),
					Evidence: "numeric identifier in authenticated JSON body; test cross-tenant/cross-user access"})
			}
		}
	}

	// SSRF / open redirect sinks in query parameters and JSON string fields.
	checkSink := func(k, v string) {
		ls := strings.ToLower(k)
		isHTTP := strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "http://") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "https://")
		switch {
		case passiveRedirectParams[ls]:
			add(PassiveTrigger{Class: "open_redirect", Severity: "medium", Param: k, Value: truncPassive(v, 160),
				Evidence: "redirect-like parameter name; test external redirect and chain with token/callback leak"})
		case passiveSSRFParams[ls]:
			add(PassiveTrigger{Class: "ssrf", Severity: "high", Param: k, Value: truncPassive(v, 160),
				Evidence: "URL-like parameter name; test internal/metadata destinations and OOB callback"})
		case isHTTP:
			add(PassiveTrigger{Class: "ssrf", Severity: "medium", Param: k, Value: truncPassive(v, 160),
				Evidence: "parameter carries an absolute URL; test whether the server fetches it"})
		}
	}
	for k, vs := range query {
		for _, v := range vs {
			checkSink(k, v)
		}
	}
	for k, v := range jsonBody {
		if s, ok := v.(string); ok {
			checkSink(k, s)
		}
	}

	// Mass-assignment keys in JSON request bodies.
	for k := range jsonBody {
		ls := strings.ToLower(k)
		if passiveMassAssignKeys[ls] {
			add(PassiveTrigger{Class: "mass_assignment", Severity: "high", Param: k,
				Value:    truncPassive(jsonScalar(jsonBody[k]), 120),
				Evidence: "privilege/plan/balance key in JSON body; test whether the server trusts client-supplied fields"})
		}
	}

	// Reflected CORS origin.
	if origin := ex.RequestHeaders.Get("Origin"); origin != "" {
		acao := respHeaders.Get("Access-Control-Allow-Origin")
		if strings.EqualFold(strings.TrimSpace(acao), origin) {
			acac := strings.EqualFold(strings.TrimSpace(respHeaders.Get("Access-Control-Allow-Credentials")), "true")
			sev, ev := "medium", "response reflects request Origin"
			if acac {
				sev, ev = "high", "response reflects request Origin with Allow-Credentials: true"
			}
			add(PassiveTrigger{Class: "cors", Severity: sev, Param: "Origin", Value: origin, Evidence: ev})
		}
	}

	// JWT header quirks (alg none, kid/jku/x5u, HS/RS confusion surface).
	if tok := passiveBearerToken(ex.RequestHeaders.Get("Authorization")); tok != "" {
		if hdr := passiveJWTHEader(tok); hdr != "" {
			low := strings.ToLower(hdr)
			if strings.Contains(low, `"alg":"none"`) || strings.Contains(low, `"kid"`) || strings.Contains(low, `"jku"`) || strings.Contains(low, `"x5u"`) {
				add(PassiveTrigger{Class: "jwt", Severity: "high", Param: "Authorization", Value: "jwt-header",
					Evidence: "JWT header quirks: " + truncPassive(hdr, 200)})
			}
		}
	}

	// Reflection sinks: input values echoed unencoded into response body/headers.
	reflected := 0
	checkReflection := func(param, value string) {
		if reflected >= 3 {
			return
		}
		v := strings.TrimSpace(value)
		if len(v) < 4 || len(v) > 200 || strings.EqualFold(v, "true") || strings.EqualFold(v, "false") {
			return
		}
		if strings.Contains(respBody, v) {
			reflected++
			add(PassiveTrigger{Class: "reflection", Severity: "medium", Param: param, Value: v,
				Evidence: "input value echoed unencoded in response body; queue XSS/SSTI reflection checks"})
			return
		}
		for k, vs := range respHeaders {
			for _, hv := range vs {
				if strings.Contains(hv, v) {
					reflected++
					add(PassiveTrigger{Class: "reflection", Severity: "medium", Param: param, Value: v,
						Evidence: "input value echoed unencoded in response header " + k + "; queue header-injection/reflection checks"})
					return
				}
			}
		}
	}
	for k, vs := range query {
		for _, v := range vs {
			checkReflection(k, v)
		}
	}
	for k, v := range jsonBody {
		if s, ok := v.(string); ok {
			checkReflection(k, s)
		}
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func truncPassive(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func jsonScalar(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x == float64(int64(x)) {
			return itoa(int(x))
		}
		return strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(jsonNum(x), ".0"), "."))
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func jsonNum(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func passiveBearerToken(auth string) string {
	auth = strings.TrimSpace(auth)
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func passiveJWTHEader(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	if err != nil {
		return ""
	}
	if !json.Valid(raw) {
		return ""
	}
	return string(raw)
}

const passiveBodyCap = 64 << 10

func capPassiveBody(b []byte) []byte {
	if len(b) <= passiveBodyCap {
		return append([]byte(nil), b...)
	}
	return append([]byte(nil), b[:passiveBodyCap]...)
}

// SetPassiveObserver installs (or clears) the callback that receives
// deterministic triggers found in newly recorded exchanges.
func (t *Traffic) SetPassiveObserver(fn func(PassiveTrigger)) {
	if t == nil {
		return
	}
	t.passiveMu.Lock()
	t.passiveObserver = fn
	t.passiveMu.Unlock()
}

// SetCanaryScanner installs (or clears) a function that scans recorded request
// and response bodies for planted second-order canary markers.
func (t *Traffic) SetCanaryScanner(fn func(string) []string) {
	if t == nil {
		return
	}
	t.passiveMu.Lock()
	t.canaryScanner = fn
	t.passiveMu.Unlock()
}

func (t *Traffic) notifyPassive(ex PassiveExchange) {
	t.passiveOnce.Do(func() {
		t.passiveCh = make(chan PassiveExchange, 256)
		go t.passiveLoop(t.passiveCh)
	})
	select {
	case t.passiveCh <- ex:
	default: // drop under extreme burst rather than blocking the recorder
	}
}

func (t *Traffic) passiveLoop(ch <-chan PassiveExchange) {
	for {
		select {
		case <-t.closed:
			return
		case ex, ok := <-ch:
			if !ok {
				return
			}
			t.runPassive(ex)
		}
	}
}

func (t *Traffic) runPassive(ex PassiveExchange) {
	t.passiveMu.RLock()
	observer := t.passiveObserver
	scanner := t.canaryScanner
	twinObs := t.stateTwinObs
	t.passiveMu.RUnlock()
	if twinObs != nil {
		func() {
			defer func() { _ = recover() }()
			twinObs(ex)
		}()
	}
	if observer == nil && scanner == nil {
		return
	}
	triggers := AnalyzeExchange(ex)
	if scanner != nil {
		seen := map[string]bool{}
		parts := []string{ex.URL, string(ex.RequestBody), string(ex.ResponseBody)}
		for _, vs := range ex.RequestHeaders {
			parts = append(parts, vs...)
		}
		for _, vs := range ex.ResponseHeaders {
			parts = append(parts, vs...)
		}
		for _, body := range parts {
			for _, marker := range scanner(body) {
				if marker == "" || seen[marker] {
					continue
				}
				seen[marker] = true
				triggers = append(triggers, PassiveTrigger{
					Class: "second_order", Severity: "high", Host: strings.ToLower(ex.Host),
					Method: strings.ToUpper(ex.Method), URL: ex.URL, Param: "canary", Value: marker,
					Evidence:   "planted canary observed again in a later exchange (stored/cross-context input)",
					Confidence: "high", Fingerprint: "second_order|" + strings.ToUpper(ex.Method) + "|" + strings.ToLower(ex.Host) + "|" + ex.URL + "|" + marker,
				})
			}
		}
	}
	if observer == nil {
		return
	}
	for _, tr := range triggers {
		func() {
			defer func() { _ = recover() }()
			observer(tr)
		}()
	}
}
