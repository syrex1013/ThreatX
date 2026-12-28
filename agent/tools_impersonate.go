package agent

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/probe"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) httpImpersonateTool() actool.CoreTool {
	return writeTool("http_impersonate",
		"Send one HTTP request with a real browser TLS/HTTP2 fingerprint using curl_cffi (chrome131 default; chrome99-154, firefox133-160, safari15_5-270, edge99/101, tor145). Use when a WAF or bot challenge blocks normal requests on TLS/HTTP2 fingerprint (Cloudflare, Akamai, DataDome). Routes through the task target gate and any configured egress plan; returns status, headers, bounded body and timing.",
		obj(map[string]any{
			"url":         str("http:// or https:// URL in task scope"),
			"method":      str("HTTP method (default GET)"),
			"headers":     str("optional JSON object of request headers"),
			"body":        str("optional request body"),
			"impersonate": str("curl_cffi browser profile (default chrome131)"),
			"timeout_s":   intp("request timeout in seconds, 1..120 (default 30)"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL         string          `json:"url"`
				Method      string          `json:"method"`
				Headers     json.RawMessage `json:"headers"`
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
				if err := json.Unmarshal(a.Headers, &headers); err != nil {
					return actool.Errorf("headers must be a JSON object of strings: " + err.Error()), nil
				}
			}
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
			bodyText := string(res.Body)
			if len(bodyText) > 64<<10 {
				bodyText = bodyText[:64<<10]
				res.Truncated = true
			}
			out, _ := json.MarshalIndent(map[string]any{
				"status": res.Status, "headers": res.Headers, "body": bodyText,
				"truncated": res.Truncated, "url": res.URL, "duration_ms": res.DurationMS,
				"impersonate": res.Impersonate,
			}, "", "  ")
			return actool.Text(string(out)), nil
		})
}
