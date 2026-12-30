package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/probe"
)

// reconLookupTool queries a fixed allowlist of public, read-only recon
// providers (certificate transparency, Wayback CDX, passive DNS, urlscan,
// host-search). These are third-party infrastructure, not the task target:
// the sandbox egress allowlist and the target-scope gate both deny them, so
// this tool runs its own ungated client in-process. The provider list and
// URL construction live in probe.OSINTLookup, which only accepts a bare
// domain — the worker can never steer the request at an arbitrary host.
func (t *ToolSet) reconLookupTool() actool.CoreTool {
	return readTool("recon_lookup",
		"Read-only OSINT recon against public providers (bypasses the sandbox egress allowlist — these are third-party services, not target traffic). kind=subdomains enumerates hostnames from certificate-transparency logs (crt.sh, certspotter fallback); kind=urls lists archived URLs from the Wayback Machine (forgotten endpoints, parameters, old API versions); kind=host_search returns host->IP pairs (hackertarget); kind=urlscan returns URLs/IPs seen by urlscan.io; kind=passive_dns returns historical DNS resolutions for origin-IP discovery behind a CDN. Feed discovered in-scope hosts into insert_assets and discovered endpoints into your testing.",
		obj(map[string]any{
			"kind":  map[string]any{"type": "string", "enum": []string{"subdomains", "urls", "host_search", "urlscan", "passive_dns"}, "description": "which recon source to query"},
			"query": str("target domain, e.g. example.com (a bare hostname — no scheme, port, or path)"),
			"limit": intp("max items to return (default 100, max 500)"),
		}, "kind", "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind  string `json:"kind"`
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			res, err := probe.OSINTLookup(ctx, reconHTTPClient(), a.Kind, a.Query, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}

// reconHTTPClient is deliberately NOT scope-gated: recon_lookup only ever
// contacts the fixed provider hosts inside probe.OSINTLookup. ProxyFromEnvironment
// still honors an operator-configured HTTP(S)_PROXY for egress routing.
func reconHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 45 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			MaxIdleConns:          8,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
		},
	}
}
