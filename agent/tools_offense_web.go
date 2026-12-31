package agent

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/probe"
)

// Web-offense audit tools: either zero-traffic analysis (security_headers,
// jwt_inspect) or a handful of scope-gated requests (cors_probe,
// redirect_probe, takeover_check).

// headerAuditResult is one header check's verdict.
type headerAuditResult struct {
	Check  string `json:"check"`
	Status string `json:"status"` // ok | missing | weak | note
	Detail string `json:"detail,omitempty"`
}

func secHeaders(h http.Header) []string { return h.Values("Set-Cookie") }

// securityHeadersTool passively audits captured response headers for missing
// or weak protective headers and unsafe cookie attributes. No traffic is sent.
func (t *ToolSet) securityHeadersTool() actool.CoreTool {
	return readTool("security_headers",
		"Audit a captured HTTP response's headers (no request sent) for missing or weak protections: CSP, HSTS, X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy, COOP, Permissions-Policy, and Set-Cookie flags (Secure/HttpOnly/SameSite). Reports each check's status: ok, missing, weak, or note. Use the response headers you already have from http_impersonate/httpx or similar.",
		obj(map[string]any{
			"headers": jsonobj("response headers as a JSON object (single values or arrays)"),
			"url":     str("optional response URL, used for cookie context"),
		}, "headers"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Headers json.RawMessage `json:"headers"`
				URL     string          `json:"url"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			h := http.Header{}
			if len(a.Headers) > 0 {
				var hdr map[string]any
				if err := json.Unmarshal(a.Headers, &hdr); err != nil {
					return actool.Errorf("headers must be a JSON object: " + err.Error()), nil
				}
				for k, v := range hdr {
					switch tv := v.(type) {
					case string:
						h.Set(k, tv)
					case []any:
						for _, item := range tv {
							s, _ := item.(string)
							h.Add(k, s)
						}
					}
				}
			}
			out := auditSecurityHeaders(h, a.URL)
			b, _ := json.MarshalIndent(map[string]any{"results": out}, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func auditSecurityHeaders(h http.Header, rawURL string) []headerAuditResult {
	get := func(name string) string { return strings.Join(h.Values(name), ", ") }
	var out []headerAuditResult
	say := func(check, st, detail string) {
		out = append(out, headerAuditResult{Check: check, Status: st, Detail: detail})
	}
	csp := get("Content-Security-Policy")
	if csp == "" {
		say("content-security-policy", "missing", "no CSP sent")
	} else if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		say("content-security-policy", "weak", "CSP contains unsafe-inline/unsafe-eval: "+csp)
	} else {
		say("content-security-policy", "ok", "")
	}
	hsts := get("Strict-Transport-Security")
	switch {
	case hsts == "":
		say("strict-transport-security", "missing", "no HSTS sent")
	case !strings.Contains(hsts, "max-age"):
		say("strict-transport-security", "weak", "HSTS without max-age: "+hsts)
	case strings.Contains(hsts, "max-age=0"):
		say("strict-transport-security", "weak", "HSTS max-age=0 disables enforcement: "+hsts)
	default:
		say("strict-transport-security", "ok", "")
	}
	if xfo := get("X-Frame-Options"); xfo == "" {
		if csp != "" && strings.Contains(csp, "frame-ancestors") {
			say("x-frame-options", "note", "absent, but CSP frame-ancestors present")
		} else {
			say("x-frame-options", "missing", "clickjacking protections absent (no X-Frame-Options, no frame-ancestors)")
		}
	} else if !strings.EqualFold(xfo, "DENY") && !strings.EqualFold(xfo, "SAMEORIGIN") {
		say("x-frame-options", "weak", "unrecognized value: "+xfo)
	} else {
		say("x-frame-options", "ok", "")
	}
	if get("X-Content-Type-Options") == "" {
		say("x-content-type-options", "missing", "MIME sniffing not blocked")
	} else {
		say("x-content-type-options", "ok", "")
	}
	if rp := get("Referrer-Policy"); rp == "" {
		say("referrer-policy", "missing", "browser default leaks full referrer")
	} else if v := strings.TrimSpace(rp); strings.EqualFold(v, "unsafe-url") || strings.EqualFold(v, "no-referrer-when-downgrade") {
		say("referrer-policy", "weak", "leaks referrer: "+v)
	} else {
		say("referrer-policy", "ok", "")
	}
	if get("Cross-Origin-Opener-Policy") == "" {
		say("cross-origin-opener-policy", "missing", "COOP absent")
	} else {
		say("cross-origin-opener-policy", "ok", "")
	}
	if get("Permissions-Policy") == "" {
		say("permissions-policy", "note", "Permissions-Policy absent (low risk alone)")
	} else {
		say("permissions-policy", "ok", "")
	}
	seen := map[string]bool{}
	for _, sc := range secHeaders(h) {
		name := strings.TrimSpace(strings.SplitN(sc, "=", 2)[0])
		if seen[name] {
			continue
		}
		seen[name] = true
		low := strings.ToLower(sc)
		var probs []string
		if !strings.Contains(low, "httponly") {
			probs = append(probs, "no HttpOnly")
		}
		if !strings.Contains(low, "secure") {
			probs = append(probs, "no Secure")
		}
		if !strings.Contains(low, "samesite") {
			probs = append(probs, "no SameSite")
		}
		if len(probs) > 0 {
			say("cookie:"+name, "weak", strings.Join(probs, ", "))
		} else {
			say("cookie:"+name, "ok", "")
		}
	}
	return out
}

// jwtInspectTool decodes a compact JWT (no network), renders the header and
// claims, humanizes epoch timestamps, flags weak algorithms, and optionally
// verifies an HMAC signature with a supplied secret.
func (t *ToolSet) jwtInspectTool() actool.CoreTool {
	return readTool("jwt_inspect",
		"Decode a JWT and audit it without sending anything: header/claims with humanized times, algorithm risk (none/weak), expiry validity, and optional HMAC signature check with a secret. Also flags embedded-role claims worth testing for privilege changes.",
		obj(map[string]any{
			"token":  str("compact JWT (header.payload.signature)"),
			"secret": str("optional HMAC secret (raw string) to verify HS256/384/512 signatures"),
		}, "token"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Token  string `json:"token"`
				Secret string `json:"secret"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			out, err := inspectJWT(strings.TrimSpace(a.Token), a.Secret)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func inspectJWT(token, secret string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, fmt.Errorf("token is not a compact JWT (want 2-3 dot-separated parts)")
	}
	header, payload := parts[0], parts[1]
	signature := ""
	if len(parts) == 3 {
		signature = parts[2]
	}
	hb, err := probe.Base64URLDecode(header)
	if err != nil {
		return nil, fmt.Errorf("header is not valid base64url: %s", err)
	}
	pb, err := probe.Base64URLDecode(payload)
	if err != nil {
		return nil, fmt.Errorf("payload is not valid base64url: %s", err)
	}
	var hdr map[string]any
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, fmt.Errorf("header is not valid JSON: %s", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(pb, &claims); err != nil {
		return nil, fmt.Errorf("payload is not valid JSON: %s", err)
	}
	alg, _ := hdr["alg"].(string)
	findings := []string{}
	switch {
	case strings.EqualFold(alg, "none"):
		findings = append(findings, "alg=none: token not signed; a server accepting it would be critical")
	case strings.HasPrefix(strings.ToUpper(alg), "HS") && secret != "":
		expect, verr := probe.HMACSign(strings.Join([]string{header, payload}, "."), secret, alg)
		switch {
		case verr != nil:
			findings = append(findings, "signature check failed: "+verr.Error())
		case !hmacEqualBase64(signature, expect):
			findings = append(findings, "signature does not verify with the supplied secret (tampered or wrong secret)")
		default:
			findings = append(findings, "signature verifies with the supplied secret: the secret is weak or reused; try it to forge other claims")
		}
	}
	if signature == "" && alg != "" && !strings.EqualFold(alg, "none") {
		findings = append(findings, "token has an empty signature segment while alg is set")
	}
	if v, ok := claims["exp"].(float64); ok {
		d := time.Unix(int64(v), 0)
		switch {
		case d.Before(time.Now()):
			findings = append(findings, fmt.Sprintf("exp is in the past (%s): token already expired", d.Format(time.RFC3339)))
		case d.Sub(time.Now()) > 365*24*time.Hour:
			findings = append(findings, fmt.Sprintf("exp far in the future (%s): long-lived token, replay value high", d.Format(time.RFC3339)))
		}
	} else {
		findings = append(findings, "no exp claim: token never expires")
	}
	for _, c := range []string{"role", "admin", "is_admin", "scope", "privilege", "user_id", "sub"} {
		if v, ok := claims[c]; ok {
			findings = append(findings, fmt.Sprintf("claim %q = %v: candidate for privilege-modification tests", c, v))
			break
		}
	}
	if _, ok := claims["jti"]; !ok {
		findings = append(findings, "no jti claim: revocation/one-time-use unlikely enforced")
	}
	humanizeTimes(claims)
	return map[string]any{
		"header":   hdr,
		"claims":   claims,
		"findings": findings,
		"signature": func() string {
			if signature == "" {
				return "(none)"
			}
			return signature
		}(),
	}, nil
}

// hmacEqualBase64 compares two base64url signature strings, padding-tolerant.
func hmacEqualBase64(a, b string) bool {
	da, ea := probe.Base64URLDecode(a)
	db, eb := probe.Base64URLDecode(b)
	return ea == nil && eb == nil && len(da) > 0 && subtle.ConstantTimeCompare(da, db) == 1
}

// humanizeTimes adds human-readable forms of common epoch-time claims under
// "<name>_h" so agents can copy raw values too.
func humanizeTimes(claims map[string]any) {
	for _, c := range []string{"iat", "exp", "nbf", "auth_time"} {
		if v, ok := claims[c].(float64); ok {
			claims[c+"_h"] = time.Unix(int64(v), 0).UTC().Format(time.RFC3339)
		}
	}
}

// corsProbeTool sends bounded CORS preflight/simple requests with injected
// origins and reports reflected ACAO/ACAC.
func (t *ToolSet) corsProbeTool() actool.CoreTool {
	return writeTool("cors_probe",
		"Test CORS misconfiguration: for each Origin candidate (yours or a small default set), send a simple GET and an OPTIONS preflight to one URL and report the echoed Access-Control-Allow-Origin/Credentials/Headers/Methods. An arbitrary origin echoed with credentials, or ACAO * with credentials, is the classic misconfig. Verify exploitability with a real cross-origin request before reporting.",
		obj(map[string]any{
			"url":     str("endpoint in task scope to test"),
			"origins": str("optional comma-separated Origin candidates (default https://evil.example, https://evil-site.example, null)"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL     string `json:"url"`
				Origins string `json:"origins"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			origins := []string{"https://evil.example", "https://evil-site.example", "null"}
			if strings.TrimSpace(a.Origins) != "" {
				origins = nil
				for _, o := range strings.Split(a.Origins, ",") {
					if o = strings.TrimSpace(o); o != "" {
						origins = append(origins, o)
					}
				}
			}
			client := t.probeHTTPClient(ctx, "cors_probe")
			results := probe.CORSScan(ctx, client, a.URL, origins)
			b, _ := json.MarshalIndent(map[string]any{"results": results}, "", "  ")
			return actool.Text(string(b)), nil
		})
}

// redirectProbeTool injects common open-redirect payloads into one parameter
// or header and reports each response's status and Location (never followed).
func (t *ToolSet) redirectProbeTool() actool.CoreTool {
	return writeTool("redirect_probe",
		"Probe one query parameter or header for open redirect: for each bounded payload, set the parameter and report the response's status and Location. A Location pointing outside the target host is a candidate open redirect — confirm the hop is real (response actually issues it) and report with evidence.",
		obj(map[string]any{
			"url":      str("base URL in task scope"),
			"param":    str("query parameter to inject"),
			"header":   str("alternative: header to inject"),
			"payloads": str("optional comma-separated payload list (default small built-in set)"),
		}, "url", "param"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL      string `json:"url"`
				Param    string `json:"param"`
				Header   string `json:"header"`
				Payloads string `json:"payloads"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			payloads := []string{
				"https://evil.example", "//evil.example", `/\\evil.example`, "https:evil.example",
				"javascript:alert(1)", "/redirect?url=https://evil.example", "//evil.example/%2f..",
			}
			if strings.TrimSpace(a.Payloads) != "" {
				payloads = nil
				for _, p := range strings.Split(a.Payloads, ",") {
					if p = strings.TrimSpace(p); p != "" {
						payloads = append(payloads, p)
					}
				}
			}
			client := t.probeHTTPClient(ctx, "redirect_probe")
			results := probe.RedirectScan(ctx, client, a.URL, a.Param, a.Header, payloads)
			b, _ := json.MarshalIndent(map[string]any{"results": results}, "", "  ")
			return actool.Text(string(b)), nil
		})
}

// takeoverCheckTool checks a hostname's CNAME and fingerprint for a known
// dangling-resource takeover signature.
func (t *ToolSet) takeoverCheckTool() actool.CoreTool {
	return writeTool("takeover_check",
		"Check a subdomain for subdomain takeover: resolve its CNAME chain, fetch the pointed resource (scope-gated), and match a bounded fingerprint set (S3, CloudFront, GitHub Pages, Azure, Heroku, Firebase, Netlify, Vercel, Surge, GitLab Pages, Readme, web.app, blogspot, Webflow, Bitbucket, Pantheon). Only a fingerprint match on a resolvable CNAME pointing to an unclaimed resource is a takeover candidate — verify by provisioning a resource where the scope allows.",
		obj(map[string]any{
			"host": str("subdomain to check"),
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host string `json:"host"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			res := probe.TakeoverCheck(ctx, t.probeHTTPClient(ctx, "takeover_check"), strings.TrimSpace(a.Host))
			b, _ := json.MarshalIndent(res, "", "  ")
			return actool.Text(string(b)), nil
		})
}
