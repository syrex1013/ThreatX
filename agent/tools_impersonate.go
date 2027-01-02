package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/evaloop"
	"github.com/syrex1013/ThreatX/probe"
)

func (t *ToolSet) httpImpersonateTool() actool.CoreTool {
	return writeTool("http_impersonate",
		"Send one HTTP request with a real browser TLS/HTTP2 fingerprint using curl_cffi (chrome131 default; chrome99-154, firefox133-160, safari15_5-270, edge99/101, tor145). Use when a WAF or bot challenge blocks normal requests on TLS/HTTP2 fingerprint (Cloudflare, Akamai, DataDome). Accepts cookies as a Cookie header string or JSON object and an optional user_agent override (e.g. the one returned by challenge_solve), and reports whether the response is still a bot challenge (cf-mitigated/challenge markers). Routes through the task target gate and any configured egress plan; returns status, headers, bounded body and timing.",
		obj(map[string]any{
			"url":    str("http:// or https:// URL in task scope"),
			"method": str("HTTP method (default GET)"),
			"headers": map[string]any{
				"description": "HTTP headers as a JSON object or a JSON-encoded object string",
				"oneOf":       []any{map[string]any{"type": "object"}, map[string]any{"type": "string"}},
			},
			"cookies":     str("optional cookies: raw Cookie header string (\"cf_clearance=...; name=value\") or JSON object {name: value}"),
			"user_agent":  str("optional User-Agent override (use the browser UA returned by challenge_solve)"),
			"body":        str("optional request body"),
			"impersonate": str("curl_cffi browser profile (default chrome131)"),
			"timeout_s":   intp("request timeout in seconds, 1..120 (default 30)"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL         string          `json:"url"`
				Method      string          `json:"method"`
				Headers     json.RawMessage `json:"headers"`
				Cookies     json.RawMessage `json:"cookies"`
				UserAgent   string          `json:"user_agent"`
				Body        string          `json:"body"`
				Impersonate string          `json:"impersonate"`
				TimeoutS    int             `json:"timeout_s"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url is required"), nil
			}
			u, err := url.Parse(strings.TrimSpace(a.URL))
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return actool.Errorf("url must be http(s)"), nil
			}
			headers := map[string]string{}
			if len(a.Headers) > 0 && string(a.Headers) != "null" {
				var raw any
				if err := json.Unmarshal(a.Headers, &raw); err != nil {
					return actool.Errorf("headers must be a JSON object of strings: " + err.Error()), nil
				}
				switch v := raw.(type) {
				case string:
					var m map[string]string
					if err := json.Unmarshal([]byte(v), &m); err != nil {
						return actool.Errorf("headers must be a JSON object of strings: " + err.Error()), nil
					}
					headers = m
				case map[string]any:
					for k, vv := range v {
						headers[k] = fmt.Sprintf("%v", vv)
					}
				default:
					return actool.Errorf("headers must be a JSON object of strings"), nil
				}
			}
			if cookie := parseCookieInput(a.Cookies); cookie != "" {
				if cur := strings.TrimSpace(headers["Cookie"]); cur != "" {
					headers["Cookie"] = cur + "; " + cookie
				} else {
					headers["Cookie"] = cookie
				}
			}
			if ua := strings.TrimSpace(a.UserAgent); ua != "" {
				headers["User-Agent"] = ua
			}
			headers = applySessionAuthMap(u.Hostname(), headers)
			timeout := time.Duration(a.TimeoutS) * time.Second
			if a.TimeoutS <= 0 {
				timeout = 30 * time.Second
			}
			if timeout > 120*time.Second {
				timeout = 120 * time.Second
			}
			gp, err := t.ephemeralGate(ctx, "http_impersonate")
			if err != nil {
				return actool.Errorf("egress gate: " + err.Error()), nil
			}
			defer gp.Close()
			res, err := probe.Impersonate(ctx, probe.ImpersonateRequest{
				URL: a.URL, Method: a.Method, Headers: headers, Body: []byte(a.Body),
				Impersonate: a.Impersonate, Timeout: timeout, ProxyURL: gp.URL(),
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			bodyText := probe.StripBoilerplate("", string(res.Body))
			if len(bodyText) > 64<<10 {
				bodyText = bodyText[:64<<10]
				res.Truncated = true
			}
			hdr := make(http.Header, len(res.Headers))
			for k, vs := range res.Headers {
				for _, v := range vs {
					hdr.Add(k, v)
				}
			}
			challenge, challengeKind := evaloop.ClassifyChallenge(res.Status, hdr, string(res.Body))
			out, _ := json.MarshalIndent(map[string]any{
				"status": res.Status, "headers": res.Headers, "body": bodyText,
				"truncated": res.Truncated, "url": res.URL, "duration_ms": res.DurationMS,
				"impersonate":        res.Impersonate,
				"challenge_detected": challenge, "challenge_kind": challengeKind,
				"cf_mitigated": hdr.Get("CF-Mitigated"),
			}, "", "  ")
			return actool.Text(string(out)), nil
		})
}

// parseCookieInput accepts either a raw Cookie header string ("a=1; b=2"), a
// JSON-encoded string, or a JSON object {name: value}, returning one Cookie
// header value ("" when empty).
func parseCookieInput(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	if strings.HasPrefix(s, "{") {
		var m map[string]string
		if json.Unmarshal(raw, &m) != nil || len(m) == 0 {
			return ""
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			if strings.TrimSpace(k) == "" {
				continue
			}
			parts = append(parts, k+"="+m[k])
		}
		return strings.Join(parts, "; ")
	}
	var str string
	if strings.HasPrefix(s, `"`) && json.Unmarshal(raw, &str) == nil {
		return strings.TrimSpace(str)
	}
	return s
}
