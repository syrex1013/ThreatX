// Package identity audits authentication and identity-provider material: JWTs,
// OAuth/OIDC redirect configuration and SAML metadata.
package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Finding struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

type JWTInfo struct {
	Valid     bool           `json:"valid"`
	Header    map[string]any `json:"header,omitempty"`
	Payload   map[string]any `json:"payload,omitempty"`
	Algorithm string         `json:"algorithm,omitempty"`
	Expired   bool           `json:"expired,omitempty"`
	Findings  []Finding      `json:"findings,omitempty"`
	Error     string         `json:"error,omitempty"`
}

// InspectJWT decodes and audits a JWT without verifying its signature.
func InspectJWT(token string) JWTInfo {
	res := JWTInfo{}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		res.Error = "not a JWT (expected header.payload.signature)"
		return res
	}
	hb, err := b64decode(parts[0])
	if err != nil {
		res.Error = "invalid header encoding: " + err.Error()
		return res
	}
	pb, err := b64decode(parts[1])
	if err != nil {
		res.Error = "invalid payload encoding: " + err.Error()
		return res
	}
	_ = json.Unmarshal(hb, &res.Header)
	_ = json.Unmarshal(pb, &res.Payload)
	res.Valid = res.Header != nil && res.Payload != nil
	res.Algorithm, _ = res.Header["alg"].(string)
	sig := ""
	if len(parts) > 2 {
		sig = parts[2]
	}
	if strings.EqualFold(res.Algorithm, "none") || sig == "" {
		res.Findings = append(res.Findings, Finding{Kind: "jwt_alg_none", Severity: "high", Detail: fmt.Sprintf("JWT uses alg=%q with %d-byte signature (unsigned token accepted if server does not require a signature)", res.Algorithm, len(sig))})
	}
	if _, ok := res.Header["jku"]; ok {
		res.Findings = append(res.Findings, Finding{Kind: "jwt_jku", Severity: "medium", Detail: "JWT header contains jku (remote JWKS URL) — check for SSRF/key injection"})
	}
	if _, ok := res.Header["x5u"]; ok {
		res.Findings = append(res.Findings, Finding{Kind: "jwt_x5u", Severity: "medium", Detail: "JWT header contains x5u (remote certificate URL)"})
	}
	if _, ok := res.Header["kid"]; ok {
		res.Findings = append(res.Findings, Finding{Kind: "jwt_kid", Severity: "info", Detail: "JWT header contains kid — test injection/path traversal if keys are loaded from disk"})
	}
	if exp, ok := res.Payload["exp"]; ok {
		switch v := exp.(type) {
		case float64:
			res.Expired = time.Unix(int64(v), 0).Before(time.Now())
		}
		if res.Expired {
			res.Findings = append(res.Findings, Finding{Kind: "jwt_expired", Severity: "info", Detail: "JWT exp claim is in the past"})
		}
	} else {
		res.Findings = append(res.Findings, Finding{Kind: "jwt_no_exp", Severity: "low", Detail: "JWT has no exp claim"})
	}
	if aud, ok := res.Payload["aud"]; ok {
		if fmt.Sprint(aud) == "" {
			res.Findings = append(res.Findings, Finding{Kind: "jwt_empty_aud", Severity: "low", Detail: "JWT aud claim is empty"})
		}
	}
	return res
}

// NoneToken rewrites a JWT header to alg=none and removes the signature.
func NoneToken(token string) (string, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return "", errors.New("identity: not a JWT")
	}
	hb, err := b64decode(parts[0])
	if err != nil {
		return "", err
	}
	payload, err := b64decode(parts[1])
	if err != nil {
		return "", err
	}
	var hdr map[string]any
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return "", err
	}
	hdr["alg"] = "none"
	nh, _ := json.Marshal(hdr)
	return b64encode(nh) + "." + b64encode(payload) + ".", nil
}

type JWTEndpointResult struct {
	URL            string    `json:"url"`
	OriginalStatus int       `json:"original_status"`
	NoneStatus     int       `json:"none_status"`
	NoneAccepted   bool      `json:"none_accepted"`
	OriginalBody   string    `json:"original_body,omitempty"`
	NoneBody       string    `json:"none_body,omitempty"`
	Findings       []Finding `json:"findings,omitempty"`
	Error          string    `json:"error,omitempty"`
}

// ProbeJWTAcceptance tests whether an endpoint accepts an alg=none token.
func ProbeJWTAcceptance(ctx context.Context, client *http.Client, endpoint, token string, headers map[string]string) JWTEndpointResult {
	res := JWTEndpointResult{URL: endpoint}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	forged, err := NoneToken(token)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	call := func(tok string) (int, string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return 0, "", err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
		return resp.StatusCode, string(b), nil
	}
	st, body, err := call(token)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.OriginalStatus, res.OriginalBody = st, trimBody(body)
	nst, nbody, err := call(forged)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.NoneStatus, res.NoneBody = nst, trimBody(nbody)
	res.NoneAccepted = nst >= 200 && nst < 300
	if res.NoneAccepted {
		res.Findings = append(res.Findings, Finding{Kind: "jwt_alg_none_accepted", Severity: "critical", Detail: fmt.Sprintf("endpoint accepted unsigned alg=none JWT (HTTP %d); original token status %d", nst, st)})
	}
	return res
}

type OAuthVariant struct {
	RedirectURI string `json:"redirect_uri"`
	Status      int    `json:"status"`
	Location    string `json:"location,omitempty"`
	Accepted    bool   `json:"accepted"`
	Error       string `json:"error,omitempty"`
}

type OAuthResult struct {
	AuthorizeURL string         `json:"authorize_url"`
	Variants     []OAuthVariant `json:"variants"`
	Findings     []Finding      `json:"findings,omitempty"`
}

// ProbeOAuthRedirect tests redirect_uri validation. The caller supplies one or
// more candidate redirect URIs (exact, suffix, path traversal, external
// host). No redirects are followed, so the Location header reveals acceptance.
func ProbeOAuthRedirect(ctx context.Context, client *http.Client, authorizeURL, clientID string, redirectURIs []string, scope string) OAuthResult {
	res := OAuthResult{AuthorizeURL: authorizeURL}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	base, err := url.Parse(strings.TrimSpace(authorizeURL))
	if err != nil || base.Scheme == "" || base.Host == "" {
		res.Findings = append(res.Findings, Finding{Kind: "invalid_authorize_url", Severity: "info", Detail: "could not parse authorize URL"})
		return res
	}
	noFollow := *client
	noFollow.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }
	for _, ruri := range redirectURIs {
		q := base.Query()
		q.Set("response_type", "code")
		q.Set("client_id", clientID)
		q.Set("redirect_uri", ruri)
		q.Set("state", "threatx-state-1")
		if scope != "" {
			q.Set("scope", scope)
		}
		u := *base
		u.RawQuery = q.Encode()
		v := OAuthVariant{RedirectURI: ruri}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			v.Error = err.Error()
			res.Variants = append(res.Variants, v)
			continue
		}
		resp, err := noFollow.Do(req)
		if err != nil {
			v.Error = err.Error()
			res.Variants = append(res.Variants, v)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		v.Status = resp.StatusCode
		v.Location = resp.Header.Get("Location")
		v.Accepted = v.Status >= 300 && v.Status < 400
		res.Variants = append(res.Variants, v)
		if v.Accepted && v.Location != "" {
			loc, _ := url.Parse(v.Location)
			want, _ := url.Parse(ruri)
			if loc != nil && want != nil && loc.Host != "" && loc.Host != want.Host {
				res.Findings = append(res.Findings, Finding{Kind: "oauth_redirect_uri_open", Severity: "high", Detail: fmt.Sprintf("redirect_uri %q redirected to unexpected host %s (%s)", ruri, loc.Host, v.Location)})
			}
			if strings.HasSuffix(strings.ToLower(ruri), "/evil") || strings.Contains(ruri, "@") || strings.Contains(strings.ToLower(ruri), "evil.") {
				res.Findings = append(res.Findings, Finding{Kind: "oauth_redirect_uri_accepted", Severity: "high", Detail: fmt.Sprintf("potentially manipulated redirect_uri accepted: %s -> %s", ruri, v.Location)})
			}
		}
	}
	return res
}

type OIDCResult struct {
	Issuer                string    `json:"issuer"`
	DiscoveryURL          string    `json:"discovery_url"`
	Status                int       `json:"status"`
	AuthorizationEndpoint string    `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string    `json:"token_endpoint,omitempty"`
	JWKSURI               string    `json:"jwks_uri,omitempty"`
	IssuerValue           string    `json:"issuer_value,omitempty"`
	PKCESupported         []string  `json:"pkce_supported,omitempty"`
	Findings              []Finding `json:"findings,omitempty"`
	Error                 string    `json:"error,omitempty"`
}

// ProbeOIDC fetches and audits an OpenID Connect discovery document.
func ProbeOIDC(ctx context.Context, client *http.Client, issuer string) OIDCResult {
	res := OIDCResult{Issuer: issuer}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	base := strings.TrimRight(issuer, "/")
	res.DiscoveryURL = base + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, res.DiscoveryURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	res.Status = resp.StatusCode
	if resp.StatusCode != 200 {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		res.Error = "invalid discovery JSON: " + err.Error()
		return res
	}
	res.AuthorizationEndpoint, _ = doc["authorization_endpoint"].(string)
	res.TokenEndpoint, _ = doc["token_endpoint"].(string)
	res.JWKSURI, _ = doc["jwks_uri"].(string)
	res.IssuerValue, _ = doc["issuer"].(string)
	if arr, ok := doc["code_challenge_methods_supported"].([]any); ok {
		for _, v := range arr {
			if s, ok := v.(string); ok {
				res.PKCESupported = append(res.PKCESupported, s)
			}
		}
	}
	if res.IssuerValue != "" && strings.TrimRight(res.IssuerValue, "/") != base {
		res.Findings = append(res.Findings, Finding{Kind: "oidc_issuer_mismatch", Severity: "medium", Detail: fmt.Sprintf("discovery issuer %q does not match requested issuer %q", res.IssuerValue, issuer)})
	}
	if res.AuthorizationEndpoint != "" && !strings.HasPrefix(res.AuthorizationEndpoint, "https://") {
		res.Findings = append(res.Findings, Finding{Kind: "oidc_http_endpoint", Severity: "medium", Detail: "authorization_endpoint is not HTTPS: " + res.AuthorizationEndpoint})
	}
	if res.TokenEndpoint != "" && !strings.HasPrefix(res.TokenEndpoint, "https://") {
		res.Findings = append(res.Findings, Finding{Kind: "oidc_http_endpoint", Severity: "medium", Detail: "token_endpoint is not HTTPS: " + res.TokenEndpoint})
	}
	if len(res.PKCESupported) == 0 {
		res.Findings = append(res.Findings, Finding{Kind: "oidc_pkce_unlisted", Severity: "low", Detail: "discovery does not advertise code_challenge_methods_supported (PKCE)"})
	} else if !containsStr(res.PKCESupported, "S256") {
		res.Findings = append(res.Findings, Finding{Kind: "oidc_pkce_weak", Severity: "medium", Detail: "PKCE S256 not advertised: " + strings.Join(res.PKCESupported, ",")})
	}
	return res
}

func containsStr(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

type SAMLMetadataResult struct {
	EntityID     string    `json:"entity_id,omitempty"`
	SSOURLs      []string  `json:"sso_urls,omitempty"`
	SigningCerts int       `json:"signing_certs"`
	Bindings     []string  `json:"bindings,omitempty"`
	Findings     []Finding `json:"findings,omitempty"`
	Error        string    `json:"error,omitempty"`
}

// AuditSAMLMetadata parses SAML IdP metadata and checks signing/binding hygiene.
func AuditSAMLMetadata(raw []byte) SAMLMetadataResult {
	res := SAMLMetadataResult{}
	dec := xml.NewDecoder(strings.NewReader(string(raw)))
	var stack []string
	for {
		tok, err := dec.Token()
		if err != nil {
			if err != io.EOF && res.Error == "" {
				res.Error = err.Error()
			}
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			switch t.Name.Local {
			case "EntityDescriptor":
				for _, a := range t.Attr {
					if a.Name.Local == "entityID" {
						res.EntityID = a.Value
					}
				}
			case "KeyDescriptor":
				for _, a := range t.Attr {
					if a.Name.Local == "use" && (a.Value == "signing" || a.Value == "") {
						res.SigningCerts++
					}
				}
			case "SingleSignOnService":
				var binding, loc string
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "Binding":
						binding = a.Value
					case "Location":
						loc = a.Value
					}
				}
				if loc != "" {
					res.SSOURLs = append(res.SSOURLs, loc)
				}
				if binding != "" {
					res.Bindings = append(res.Bindings, binding)
					if strings.Contains(binding, "HTTP-Redirect") {
						res.Findings = append(res.Findings, Finding{Kind: "saml_redirect_binding", Severity: "low", Detail: "HTTP-Redirect SSO binding ×possible XML signature wrapping surface"})
					}
				}
			}
		case xml.EndElement:
			if len(stack) > 2 && t.Name.Local == "KeyDescriptor" {
				// count handled on start
			}
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if res.EntityID == "" {
		res.Findings = append(res.Findings, Finding{Kind: "saml_missing_entity_id", Severity: "low", Detail: "metadata has no entityID"})
	}
	if res.SigningCerts == 0 {
		res.Findings = append(res.Findings, Finding{Kind: "saml_no_signing_cert", Severity: "high", Detail: "IdP metadata does not advertise a signing certificate"})
	}
	if len(res.SSOURLs) == 0 {
		res.Findings = append(res.Findings, Finding{Kind: "saml_no_sso", Severity: "medium", Detail: "no SingleSignOnService endpoint in metadata"})
	}
	return res
}

func b64decode(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func b64encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func trimBody(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		return s[:300]
	}
	return s
}

// RoleSessionMeta is the secret-free role session summary an operator API may
// return. Raw cookies/headers never leave the RAM-only vault.
type RoleSessionMeta struct {
	Role        string   `json:"role"`
	Origin      string   `json:"origin"`
	CookieNames []string `json:"cookie_names"`
	HeaderNames []string `json:"header_names"`
	CSRFHeaders []string `json:"csrf_headers,omitempty"`
	ExpiresAt   string   `json:"expires_at,omitempty"`
	Status      string   `json:"status"`
}

// RedactCookieHeader returns only the cookie names from a Cookie header value,
// never the cookie values.
func RedactCookieHeader(cookieHeader string) []string {
	var names []string
	for _, part := range strings.Split(cookieHeader, ";") {
		name, _, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && name != "" {
			names = append(names, strings.TrimSpace(name))
		}
	}
	return names
}
