package probe

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ImpersonateRequest is one HTTP request sent with a browser TLS/HTTP2
// fingerprint via curl_cffi. ProxyURL optionally points at the task's loopback
// egress gate proxy.
type ImpersonateRequest struct {
	URL          string            `json:"url"`
	Method       string            `json:"method,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         []byte            `json:"body,omitempty"`
	Impersonate  string            `json:"impersonate,omitempty"`
	Timeout      time.Duration     `json:"-"`
	ProxyURL     string            `json:"-"`
	MaxBodyBytes int               `json:"-"`
}

// ImpersonateResponse is the bounded response returned by curl_cffi.
type ImpersonateResponse struct {
	Status      int                 `json:"status"`
	Headers     map[string][]string `json:"headers"`
	Body        []byte              `json:"body"`
	Truncated   bool                `json:"truncated"`
	URL         string              `json:"url"`
	DurationMS  int64               `json:"duration_ms"`
	Impersonate string              `json:"impersonate"`
}

const impersonateScript = `import sys,json,base64,time
from curl_cffi import requests
d=json.load(sys.stdin)
headers=d.get("headers") or None
body=base64.b64decode(d.get("body_b64") or "")
method=(d.get("method") or "GET").upper()
if method in ("GET","HEAD","OPTIONS") and not body:
    body=None
kw=dict(headers=headers, data=body, impersonate=d.get("impersonate") or "chrome131",
        timeout=d.get("timeout") or 30, allow_redirects=True, verify=True)
proxy=d.get("proxy") or ""
if proxy:
    kw["proxies"]={"http":proxy,"https":proxy}
start=time.time()
r=requests.request(method, d["url"], **kw)
elapsed=int((time.time()-start)*1000)
limit=int(d.get("max_body") or (2*1024*1024))
raw=r.content or b""
truncated=len(raw)>limit
if truncated:
    raw=raw[:limit]
hdrs={}
for k,v in r.headers.items():
    hdrs.setdefault(k,[]).append(v)
out={"status":r.status_code,"headers":hdrs,"body_b64":base64.b64encode(raw).decode(),
     "truncated":truncated,"url":str(r.url),"duration_ms":elapsed}
sys.stdout.write(json.dumps(out))
`

var curlCffiProfiles = map[string]bool{
	"chrome99": true, "chrome100": true, "chrome101": true, "chrome104": true,
	"chrome107": true, "chrome110": true, "chrome116": true, "chrome119": true,
	"chrome120": true, "chrome123": true, "chrome124": true, "chrome131": true,
	"chrome131_android": true, "chrome133a": true, "chrome136": true,
	"chrome142": true, "chrome145": true, "chrome146": true, "chrome150": true,
	"chrome151": true, "chrome151_macos": true, "chrome152": true,
	"chrome152_macos": true, "chrome154": true,
	"firefox133": true, "firefox135": true, "firefox144": true, "firefox147": true,
	"firefox153": true, "firefox154": true, "firefox155": true, "firefox160": true,
	"safari15_3": true, "safari15_5": true, "safari17_0": true, "safari18_0": true,
	"safari18_0_ios": true, "safari184": true, "safari260": true, "safari2601": true,
	"safari270": true, "edge99": true, "edge101": true, "tor145": true,
}

// ValidImpersonateProfile reports whether name is a known curl_cffi profile.
func ValidImpersonateProfile(name string) bool {
	return curlCffiProfiles[strings.ToLower(strings.TrimSpace(name))]
}

// Impersonate executes one HTTP request through python3 curl_cffi. A non-empty
// ProxyURL routes through an HTTP proxy (the task egress gate proxy). No shell
// is invoked and the request payload is passed as JSON on stdin.
func Impersonate(ctx context.Context, req ImpersonateRequest) (*ImpersonateResponse, error) {
	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" {
		return nil, errors.New("url is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("url must be http(s): %q", rawURL)
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	profile := strings.ToLower(strings.TrimSpace(req.Impersonate))
	if profile == "" {
		profile = "chrome131"
	}
	if !ValidImpersonateProfile(profile) {
		return nil, fmt.Errorf("unsupported impersonate profile %q", profile)
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if timeout > 120*time.Second {
		timeout = 120 * time.Second
	}
	maxBody := req.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 2 << 20
	}
	payload := map[string]any{
		"url": rawURL, "method": method, "headers": req.Headers,
		"body_b64":    base64.StdEncoding.EncodeToString(req.Body),
		"impersonate": profile, "timeout": int(timeout.Seconds()),
		"proxy": req.ProxyURL, "max_body": maxBody,
	}
	doc, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		return nil, errors.New("curl_cffi unavailable: python3 not found")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, python, "-c", impersonateScript)
	cmd.Env = append(os.Environ(), "PYTHONIOENCODING=utf-8")
	cmd.Stdin = bytes.NewReader(doc)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 800 {
			msg = msg[:800]
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("curl_cffi request timed out: %w", ctx.Err())
		}
		return nil, fmt.Errorf("curl_cffi failed: %s", msg)
	}
	var out struct {
		Status     int                 `json:"status"`
		Headers    map[string][]string `json:"headers"`
		BodyB64    string              `json:"body_b64"`
		Truncated  bool                `json:"truncated"`
		URL        string              `json:"url"`
		DurationMS int64               `json:"duration_ms"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		return nil, fmt.Errorf("curl_cffi output: %w", err)
	}
	body, err := base64.StdEncoding.DecodeString(out.BodyB64)
	if err != nil {
		return nil, fmt.Errorf("curl_cffi body: %w", err)
	}
	if len(body) > maxBody {
		body = body[:maxBody]
		out.Truncated = true
	}
	headers := make(map[string][]string, len(out.Headers))
	for k, vs := range out.Headers {
		headers[http.CanonicalHeaderKey(k)] = vs
	}
	return &ImpersonateResponse{
		Status: out.Status, Headers: headers, Body: body, Truncated: out.Truncated,
		URL: out.URL, DurationMS: out.DurationMS, Impersonate: profile,
	}, nil
}
