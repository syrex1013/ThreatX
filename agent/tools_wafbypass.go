package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/probe"
)

// wafBypassTool returns bounded WAF/Cloudflare evasion candidate payloads and
// optionally probes them against an in-scope URL, comparing status/body hash to
// a benign baseline. A changed answer is a difference to investigate, never a
// proven bypass.
func (t *ToolSet) wafBypassTool() actool.CoreTool {
	return writeTool("waf_bypass",
		"Generate bounded WAF/Cloudflare bypass candidate mutations (kinds: sqli, xss, traversal, cloudflare) and optionally probe them against an in-scope URL with a scope-gated client. Reports baseline vs each variant's status/size/body-hash difference; a difference is not proof of a bypass.",
		obj(map[string]any{
			"kind":  str("sqli | xss | traversal | command_injection | cloudflare"),
			"url":   str("optional target URL to probe (must be in task scope)"),
			"param": str("query parameter to inject payload into (default q)"),
			"max":   intp("max variants to probe (default 8, cap 15)"),
		}, "kind"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind, URL, Param string
				Max              int `json:"max"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			variants := probe.BypassVariants(a.Kind)
			if len(variants) == 0 {
				return actool.Errorf("unknown kind (use sqli, xss, traversal, command_injection or cloudflare)"), nil
			}
			out := map[string]any{"kind": a.Kind, "variants": variants, "note": "candidates only; verify against application behavior and confirm impact"}
			if strings.TrimSpace(a.URL) == "" {
				return jsonResult(out)
			}
			max := a.Max
			if max <= 0 || max > len(variants) {
				max = len(variants)
			}
			param := a.Param
			if param == "" {
				param = "q"
			}
			client := t.probeHTTPClient(ctx, "waf_bypass")
			base, err := url.Parse(a.URL)
			if err != nil {
				return actool.Errorf("invalid url: " + err.Error()), nil
			}
			status, size, hash, err := t.baselineFetch(ctx, client, base.String(), "")
			if err != nil {
				return actool.Errorf("baseline request failed: " + err.Error()), nil
			}
			results := make([]map[string]any, 0, max)
			for i, v := range variants[:max] {
				if ctx.Err() != nil {
					break
				}
				target := *base
				qv := target.Query()
				headerName, headerVal := "", ""
				if strings.Contains(v.Payload, ": ") && !strings.HasPrefix(v.Payload, "http") {
					parts := strings.SplitN(v.Payload, ": ", 2)
					if len(parts) == 2 && !strings.ContainsAny(parts[0], " <>=/'\"") && len(parts[0]) < 40 {
						headerName, headerVal = parts[0], parts[1]
					}
				}
				if headerName == "" {
					qv.Set(param, v.Payload)
					target.RawQuery = qv.Encode()
				}
				st, sz, h, err := t.baselineFetch(ctx, client, target.String(), headerKV(headerName, headerVal))
				r := map[string]any{"index": i, "technique": v.Technique, "variant": v}
				if err != nil {
					r["error"] = err.Error()
				} else {
					r["status"] = st
					r["size"] = sz
					r["hash"] = h
					r["changed"] = st != status || sz != size || h != hash
				}
				results = append(results, r)
			}
			out["baseline"] = map[string]any{"status": status, "size": size, "hash": hash}
			out["results"] = results
			return jsonResult(out)
		})
}

func headerKV(name, val string) string {
	if name == "" {
		return ""
	}
	return name + ": " + val
}

func (t *ToolSet) baselineFetch(ctx context.Context, client *http.Client, rawURL, header string) (int, int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, 0, "", err
	}
	if header != "" {
		if name, val, ok := strings.Cut(header, ": "); ok {
			if strings.EqualFold(name, "host") {
				// net/http ignores a Host entry in the header map; the request
				// line and virtual-host routing use req.Host.
				req.Host = val
			} else {
				req.Header.Set(name, val)
			}
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := client.Do(req.WithContext(cctx))
	if err != nil {
		return 0, 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	sum := sha256.Sum256(body)
	return resp.StatusCode, len(body), hex.EncodeToString(sum[:8]), nil
}

var _ = fmt.Sprintf
