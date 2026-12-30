package probe

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"hash"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CORSScan sends one simple GET and one preflight OPTIONS per origin and
// reports the CORS response headers. Bounded to the caller-provided origins.
type CORSResult struct {
	Origin          string   `json:"origin"`
	Method          string   `json:"method"`
	Status          int      `json:"status"`
	Error           string   `json:"error,omitempty"`
	AllowOrigin     string   `json:"allow_origin,omitempty"`
	AllowHeaders    string   `json:"allow_headers,omitempty"`
	AllowMethods    string   `json:"allow_methods,omitempty"`
	AllowCreds      string   `json:"allow_credentials,omitempty"`
	OriginReflected bool     `json:"origin_reflected,omitempty"`
	Note            string   `json:"note,omitempty"`
	Vary            []string `json:"vary,omitempty"`
}

// CORSScan issues the bounded CORS probes. Origins are sent verbatim
// (case-preserved) so reflection is measurable. It reports only what the
// server answered; exploitability is the agent's call.
func CORSScan(ctx context.Context, client *http.Client, raw string, origins []string) []CORSResult {
	out := make([]CORSResult, 0, len(origins)*2)
	for _, origin := range origins {
		for _, method := range []string{http.MethodGet, http.MethodOptions} {
			res := CORSResult{Origin: origin, Method: method, Status: -1}
			req, err := http.NewRequestWithContext(ctx, method, raw, nil)
			if err != nil {
				res.Error = err.Error()
				out = append(out, res)
				continue
			}
			req.Header.Set("Origin", origin)
			req.Header.Set("Access-Control-Request-Method", "GET")
			req.Header.Set("Access-Control-Request-Headers", "X-Custom")
			resp, err := client.Do(req)
			if err != nil {
				res.Error = err.Error()
				out = append(out, res)
				continue
			}
			_ = resp.Body.Close()
			res.Status = resp.StatusCode
			res.AllowOrigin = resp.Header.Get("Access-Control-Allow-Origin")
			res.AllowCreds = resp.Header.Get("Access-Control-Allow-Credentials")
			res.AllowHeaders = resp.Header.Get("Access-Control-Allow-Headers")
			res.AllowMethods = resp.Header.Get("Access-Control-Allow-Methods")
			res.OriginReflected = strings.EqualFold(res.AllowOrigin, origin) && origin != ""
			if res.OriginReflected && strings.EqualFold(strings.TrimSpace(res.AllowCreds), "true") {
				res.Note = "origin reflected with credentials: client-exploitable CORS candidate"
			} else if res.AllowOrigin == "*" && res.AllowCreds != "" {
				res.Note = "wildcard ACAO with credentials header present: clients reject it, but check authenticated responses"
			}
			for _, v := range resp.Header.Values("Vary") {
				res.Vary = append(res.Vary, v)
			}
			out = append(out, res)
		}
	}
	return out
}

// RedirectScan injects payloads into one query parameter (or header) and
// reports status plus the Location the server answered with. Redirects are
// never followed so every hop is visible in one pass.
type RedirectResult struct {
	Payload  string `json:"payload"`
	ProbeURL string `json:"probe_url"`
	Status   int    `json:"status"`
	Location string `json:"location,omitempty"`
	Error    string `json:"error,omitempty"`
	Note     string `json:"note,omitempty"`
}

// RedirectScan builds the requests and collects results. param or header must
// be set (exactly one). Redirects are never followed: the passed client is
// wrapped so every response is the raw hop.
func RedirectScan(ctx context.Context, client *http.Client, raw, param, header string, payloads []string) []RedirectResult {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	noFollow := *client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &noFollow
	if len(payloads) > 32 {
		payloads = payloads[:32]
	}
	out := make([]RedirectResult, 0, len(payloads))
	for _, p := range payloads {
		req, probeURL, err := redirectRequest(ctx, raw, param, header, p)
		res := RedirectResult{Payload: p, ProbeURL: probeURL, Status: -1}
		if err != nil {
			res.Error = err.Error()
			out = append(out, res)
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			res.Error = err.Error()
			out = append(out, res)
			continue
		}
		_ = resp.Body.Close()
		res.Status = resp.StatusCode
		res.Location = resp.Header.Get("Location")
		if loc := res.Location; loc != "" {
			target, terr := url.Parse(loc)
			base, _ := url.Parse(raw)
			if terr == nil && base != nil && target.Host != "" && !strings.EqualFold(target.Host, base.Host) {
				res.Note = "location points outside the target host: candidate open redirect"
			}
		}
		out = append(out, res)
	}
	return out
}

// redirectRequest builds the request for one payload into param or header.
func redirectRequest(ctx context.Context, raw, param, header, payload string) (*http.Request, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, "", fmt.Errorf("url must be an http(s) URL, got %q", raw)
	}
	switch {
	case param != "" && header != "":
		return nil, "", fmt.Errorf("use param or header, not both")
	case param != "":
		q := u.Query()
		q.Set(param, payload)
		u2 := *u
		u2.RawQuery = q.Encode()
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, u2.String(), nil)
		if rerr != nil {
			return nil, "", rerr
		}
		return req, u2.String(), nil
	case header != "":
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set(header, payload)
		return req, u.String(), nil
	default:
		return nil, "", fmt.Errorf("param or header is required")
	}
}

// TakeoverService is one known takeable CNAME + its unclaimed-resource marker.
type TakeoverService struct {
	CNAME  string `json:"cname"`
	Marker string `json:"marker"`
	Note   string `json:"note"`
}

// takeoverServices is the bounded, commonly-exploitable fingerprint set.
var takeoverServices = []TakeoverService{
	{CNAME: ".s3.amazonaws.com", Marker: "NoSuchBucket", Note: "S3 bucket unclaimed: provisionable bucket name"},
	{CNAME: ".cloudfront.net", Marker: "Bad request", Note: "CloudFront distribution missing origin: verify ERROR type"},
	{CNAME: ".github.io", Marker: "There isn't a GitHub Pages site here", Note: "GitHub Pages repo unclaimed"},
	{CNAME: ".azurewebsites.net", Marker: "404 Web Site not found", Note: "Azure Web App slot unclaimed"},
	{CNAME: ".cloudapp.azure.com", Marker: "404", Note: "Azure DNS label available"},
	{CNAME: ".herokuapp.com", Marker: "No such app", Note: "Heroku app name available"},
	{CNAME: ".firebaseapp.com", Marker: "Site not found", Note: "Firebase hosting not provisioned"},
	{CNAME: ".netlify.app", Marker: "Not found - request id", Note: "Netlify site unclaimed"},
	{CNAME: ".vercel.app", Marker: "DEPLOYMENT_NOT_FOUND", Note: "Vercel deployment unclaimed"},
	{CNAME: ".surge.sh", Marker: "project not found", Note: "Surge project unclaimed"},
	{CNAME: ".gitlab.io", Marker: "GitLab page not found", Note: "GitLab Pages repo unclaimed"},
	{CNAME: ".readme.io", Marker: "Project doesn't exist", Note: "Readme project unclaimed"},
	{CNAME: ".web.app", Marker: "Not found", Note: "Firebase web.app unclaimed"},
	{CNAME: ".blogspot.com", Marker: "The blog you were looking for was not found", Note: "Blogger blog unclaimed"},
	{CNAME: ".webflow.io", Marker: "There isn't a website here", Note: "Webflow site unclaimed"},
	{CNAME: ".bitbucket.io", Marker: "Repository not found", Note: "Bitbucket pages unclaimed"},
	{CNAME: ".pantheonsite.io", Marker: "The gods are wise", Note: "Pantheon site unclaimed"},
}

// takeoverCNAME reports the first matching service suffix, if any.
func takeoverCNAME(cname string) (TakeoverService, bool) {
	low := strings.ToLower(cname)
	for _, svc := range takeoverServices {
		if strings.HasSuffix(low, svc.CNAME) {
			return svc, true
		}
	}
	return TakeoverService{}, false
}

// TakeoverCheck resolves the host's CNAME chain, fetches the pointed resource
// over the scope-gated client, and matches the bounded fingerprint set. Only a
// CNAME + marker match is a takeover candidate, never a confirmed takeover.
func TakeoverCheck(ctx context.Context, client *http.Client, host string) map[string]any {
	host = strings.ToLower(strings.TrimSpace(host))
	out := map[string]any{"host": host, "candidates": []map[string]any{}}
	if host == "" {
		out["error"] = "host is required"
		return out
	}
	cname, err := net.DefaultResolver.LookupCNAME(ctx, host+".")
	if err != nil {
		out["error"] = "cname lookup: " + err.Error()
		return out
	}
	cname = strings.TrimSuffix(cname, ".")
	out["cname"] = cname
	if cname == "" || strings.EqualFold(cname, host) {
		out["note"] = "no CNAME (or self-CNAME): not obviously takeable via this vector"
		return out
	}
	svc, ok := takeoverCNAME(cname)
	if !ok {
		out["note"] = "CNAME points to an untracked service; consider manual verification"
		return out
	}
	out["service"] = svc.CNAME
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	resp, err := client.Do(req)
	if err != nil {
		out["http_error"] = err.Error()
		out["note"] = "no HTTP response: takeover needs an HTTP fingerprint; if the resource is actually gone this may be a dead-end"
		return out
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	text := string(buf[:n])
	out["status"] = resp.StatusCode
	var cands []map[string]any
	if strings.Contains(text, svc.Marker) {
		cands = append(cands, map[string]any{
			"service": svc.CNAME, "marker": svc.Marker, "note": svc.Note,
		})
	}
	out["candidates"] = cands
	return out
}

// HMACSign computes the JWT HMAC signature for signingInput and returns its
// base64url form, so callers can compare it against the token's signature.
func HMACSign(signingInput, secret, alg string) (string, error) {
	var h func() hash.Hash
	switch strings.ToUpper(alg) {
	case "HS256":
		h = sha256.New
	case "HS384":
		h = sha512.New384
	case "HS512":
		h = sha512.New
	default:
		return "", fmt.Errorf("alg %q not supported for HMAC verification", alg)
	}
	mac := hmac.New(h, []byte(secret))
	mac.Write([]byte(signingInput))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// Base64URLDecode wraps RawURLEncoding with padding tolerance.
func Base64URLDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}
