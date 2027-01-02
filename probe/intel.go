package probe

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// HTMLForm is one discovered HTML form (auth/input surface).
type HTMLForm struct {
	Action string   `json:"action"`
	Method string   `json:"method"`
	Inputs []string `json:"inputs"`
	HasPwd bool     `json:"has_password,omitempty"`
}

// HTMLSurface is the deterministic surface map of one HTML page.
type HTMLSurface struct {
	Title   string     `json:"title,omitempty"`
	Links   []string   `json:"links,omitempty"`
	Scripts []string   `json:"scripts,omitempty"`
	Forms   []HTMLForm `json:"forms,omitempty"`
	Auth    []string   `json:"auth_paths,omitempty"`
}

// JSIntel is the deterministic client-side intelligence extracted from a JS
// bundle or sourcemap.
type JSIntel struct {
	Routes       []CatalogRoute `json:"routes,omitempty"`
	FeatureFlags []string       `json:"feature_flags,omitempty"`
	GraphQLOps   []string       `json:"graphql_ops,omitempty"`
	SourceMapURL string         `json:"sourcemap_url,omitempty"`
}

// BootstrapResult is the pre-populated deterministic asset-graph seed handed to
// the planner before the first LLM round.
type BootstrapResult struct {
	URL          string            `json:"url"`
	FinalURL     string            `json:"final_url,omitempty"`
	Status       int               `json:"status"`
	Proto        string            `json:"proto,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Title        string            `json:"title,omitempty"`
	TechStack    []string          `json:"tech_stack,omitempty"`
	Surface      HTMLSurface       `json:"surface"`
	Routes       []CatalogRoute    `json:"routes,omitempty"`
	FeatureFlags []string          `json:"feature_flags,omitempty"`
	GraphQLOps   []string          `json:"graphql_ops,omitempty"`
	SourceMaps   []string          `json:"sourcemaps,omitempty"`
	BodySample   string            `json:"body_sample,omitempty"`
	Error        string            `json:"error,omitempty"`
}

var (
	htmlTitleTagRe   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	htmlScriptSrcRe  = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"'>\s]+)["']`)
	htmlLinkHrefRe2  = regexp.MustCompile(`(?is)<link[^>]+href=["']([^"'>\s]+)["']`)
	htmlAnchorRe     = regexp.MustCompile(`(?is)<a[^>]+href=["']([^"'>\s]+)["']`)
	htmlFormRe       = regexp.MustCompile(`(?is)<form[^>]*>.*?</form>`)
	htmlFormActionRe = regexp.MustCompile(`(?is)<form[^>]*action=["']([^"']*)["']`)
	htmlFormMethodRe = regexp.MustCompile(`(?is)<form[^>]*method=["']([^"']*)["']`)
	htmlInputNameRe  = regexp.MustCompile(`(?is)<(?:input|select|textarea)[^>]*name=["']([^"']+)["']`)
	htmlInputTypeRe  = regexp.MustCompile(`(?is)<input[^>]*type=["']([^"']+)["']`)
	sourceMapRe      = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s'"]+)`)
	featureFlagRe    = regexp.MustCompile(`(?i)\b((?:feature|flag|enable|beta|experimental)[A-Za-z0-9_]{2,})\b`)
	graphqlOpRe      = regexp.MustCompile(`(?m)\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)`)
)

// TechStackFingerprint derives a compact tech-stack list from headers and body.
func TechStackFingerprint(headers http.Header, body string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	server := strings.ToLower(headers.Get("Server"))
	powered := strings.ToLower(headers.Get("X-Powered-By"))
	via := strings.ToLower(headers.Get("Via"))
	for _, kv := range []struct{ needle, label string }{
		{"cloudflare", "cloudflare"}, {"nginx", "nginx"}, {"apache", "apache"},
		{"iis", "iis"}, {"caddy", "caddy"}, {"envoy", "envoy"}, {"akamai", "akamai"},
		{"cloudfront", "cloudfront"}, {"varnish", "varnish"},
	} {
		if strings.Contains(server+via, kv.needle) {
			add(kv.label)
		}
	}
	for _, kv := range []struct{ needle, label string }{
		{"php", "php"}, {"asp.net", "aspnet"}, {"express", "express"},
		{"next.js", "nextjs"}, {"node", "node"}, {"django", "django"},
		{"flask", "flask"}, {"rails", "rails"}, {"java", "java"}, {"spring", "spring"},
	} {
		if strings.Contains(powered, kv.needle) {
			add(kv.label)
		}
	}
	low := strings.ToLower(body)
	for _, kv := range []struct{ needle, label string }{
		{"wp-content", "wordpress"}, {"__next_data__", "nextjs"}, {"_nuxt", "nuxt"},
		{"react", "react"}, {"vue", "vue"}, {"angular", "angular"},
		{"jquery", "jquery"}, {"bootstrap", "bootstrap"}, {"tailwind", "tailwind"},
		{"graphql", "graphql"}, {"swagger", "swagger"}, {"openapi", "openapi"},
		{"drupal", "drupal"}, {"joomla", "joomla"}, {"shopify", "shopify"},
		{"recaptcha", "recaptcha"}, {"turnstile", "turnstile"},
	} {
		if strings.Contains(low, kv.needle) {
			add(kv.label)
		}
	}
	for _, c := range headers.Values("Set-Cookie") {
		cl := strings.ToLower(c)
		for _, kv := range []struct{ needle, label string }{
			{"phpsessid", "php"}, {"jsessionid", "java"}, {"asp.net_sessionid", "aspnet"},
			{"laravel_session", "laravel"}, {"wordpress_", "wordpress"},
		} {
			if strings.Contains(cl, kv.needle) {
				add(kv.label)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ParseHTMLSurface maps links, scripts, forms and auth-looking paths.
func ParseHTMLSurface(baseURL, body string) HTMLSurface {
	out := HTMLSurface{}
	if m := htmlTitleTagRe.FindStringSubmatch(body); len(m) > 1 {
		out.Title = strings.Join(strings.Fields(stripTags(m[1])), " ")
	}
	base, _ := url.Parse(baseURL)
	addResolved := func(dst *[]string, seen map[string]bool, raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "#") {
			return
		}
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		if base != nil {
			u = base.ResolveReference(u)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return
		}
		s := u.String()
		if seen[s] {
			return
		}
		seen[s] = true
		*dst = append(*dst, s)
	}
	seenLinks := map[string]bool{}
	for _, m := range htmlAnchorRe.FindAllStringSubmatch(body, 80) {
		if len(m) > 1 {
			addResolved(&out.Links, seenLinks, m[1])
		}
	}
	for _, m := range htmlLinkHrefRe2.FindAllStringSubmatch(body, 40) {
		if len(m) > 1 {
			addResolved(&out.Links, seenLinks, m[1])
		}
	}
	seenScripts := map[string]bool{}
	for _, m := range htmlScriptSrcRe.FindAllStringSubmatch(body, 60) {
		if len(m) > 1 {
			addResolved(&out.Scripts, seenScripts, m[1])
		}
	}
	for _, fm := range htmlFormRe.FindAllString(body, 20) {
		form := HTMLForm{Method: "GET"}
		if m := htmlFormActionRe.FindStringSubmatch(fm); len(m) > 1 {
			form.Action = strings.TrimSpace(m[1])
			if base != nil {
				if u, err := base.Parse(form.Action); err == nil {
					form.Action = u.String()
				}
			}
		}
		if m := htmlFormMethodRe.FindStringSubmatch(fm); len(m) > 1 {
			if mm := strings.ToUpper(strings.TrimSpace(m[1])); mm != "" {
				form.Method = mm
			}
		}
		for _, m := range htmlInputNameRe.FindAllStringSubmatch(fm, 40) {
			if len(m) > 1 {
				form.Inputs = append(form.Inputs, m[1])
			}
		}
		for _, m := range htmlInputTypeRe.FindAllStringSubmatch(fm, 40) {
			if len(m) > 1 && strings.EqualFold(m[1], "password") {
				form.HasPwd = true
			}
		}
		out.Forms = append(out.Forms, form)
	}
	seenAuth := map[string]bool{}
	for _, raw := range append(append([]string{}, out.Links...), scriptsToPaths(out.Scripts)...) {
		low := strings.ToLower(raw)
		for _, kw := range []string{"login", "signin", "signup", "register", "forgot", "reset", "oauth", "sso", "auth", "admin"} {
			if strings.Contains(low, kw) && !seenAuth[raw] {
				seenAuth[raw] = true
				out.Auth = append(out.Auth, raw)
				break
			}
		}
	}
	for _, f := range out.Forms {
		if f.HasPwd && f.Action != "" && !seenAuth[f.Action] {
			seenAuth[f.Action] = true
			out.Auth = append(out.Auth, f.Action)
		}
	}
	return out
}

func scriptsToPaths(scripts []string) []string { return scripts }

func stripTags(s string) string {
	var b strings.Builder
	in := false
	for _, r := range s {
		switch r {
		case '<':
			in = true
		case '>':
			in = false
		default:
			if !in {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// MineJS extracts routes, feature flags, GraphQL operations and the sourcemap
// URL from one JavaScript bundle.
func MineJS(baseURL, js string) JSIntel {
	out := JSIntel{Routes: ExtractCatalogRoutes(baseURL, js, "js")}
	if m := sourceMapRe.FindStringSubmatch(js); len(m) > 1 {
		out.SourceMapURL = strings.TrimSpace(m[1])
	}
	seenFlag := map[string]bool{}
	for _, m := range featureFlagRe.FindAllStringSubmatch(js, 60) {
		if len(m) < 2 {
			continue
		}
		flag := strings.TrimSpace(m[1])
		if len(flag) < 4 || seenFlag[flag] {
			continue
		}
		seenFlag[flag] = true
		out.FeatureFlags = append(out.FeatureFlags, flag)
	}
	seenOp := map[string]bool{}
	for _, m := range graphqlOpRe.FindAllStringSubmatch(js, 60) {
		if len(m) < 3 {
			continue
		}
		op := m[1] + " " + m[2]
		if seenOp[op] {
			continue
		}
		seenOp[op] = true
		out.GraphQLOps = append(out.GraphQLOps, op)
	}
	sort.Strings(out.FeatureFlags)
	sort.Strings(out.GraphQLOps)
	return out
}

// ParseSourceMap extracts and mines sourcesContent from a .map document.
func ParseSourceMap(baseURL string, raw []byte) JSIntel {
	var doc struct {
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
	}
	out := JSIntel{}
	if json.Unmarshal(raw, &doc) != nil {
		return out
	}
	seen := map[string]bool{}
	addRoute := func(r CatalogRoute) {
		k := r.Method + " " + r.URL + " " + r.Operation
		if seen[k] {
			return
		}
		seen[k] = true
		out.Routes = append(out.Routes, r)
	}
	for _, content := range doc.SourcesContent {
		if content == "" {
			continue
		}
		intel := MineJS(baseURL, content)
		for _, r := range intel.Routes {
			addRoute(r)
		}
		out.FeatureFlags = appendUniqueStrings(out.FeatureFlags, intel.FeatureFlags...)
		out.GraphQLOps = appendUniqueStrings(out.GraphQLOps, intel.GraphQLOps...)
	}
	sort.Strings(out.FeatureFlags)
	sort.Strings(out.GraphQLOps)
	return out
}

func appendUniqueStrings(dst []string, vs ...string) []string {
	seen := map[string]bool{}
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range vs {
		if s != "" && !seen[s] {
			seen[s] = true
			dst = append(dst, s)
		}
	}
	return dst
}

// BootstrapOptions bounds the deterministic bootstrap pipeline.
type BootstrapOptions struct {
	MaxScripts     int
	MaxSourceMaps  int
	MaxBodyBytes   int64
	MaxScriptBytes int64
}

func (o BootstrapOptions) withDefaults() BootstrapOptions {
	if o.MaxScripts <= 0 {
		o.MaxScripts = 8
	}
	if o.MaxSourceMaps <= 0 {
		o.MaxSourceMaps = 4
	}
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = 512 << 10
	}
	if o.MaxScriptBytes <= 0 {
		o.MaxScriptBytes = 512 << 10
	}
	return o
}

// Bootstrap performs the fast, zero-LLM deterministic recon pass: fetch the
// target, map forms/links/scripts, fetch same-origin JS bundles and sourcemaps,
// extract routes/flags/GraphQL operations, and probe common schema paths. The
// caller supplies the scope-gated client and applies the result to the asset
// graph and route catalog.
func Bootstrap(ctx context.Context, client *http.Client, targetURL string, opts BootstrapOptions) BootstrapResult {
	opts = opts.withDefaults()
	res := BootstrapResult{URL: targetURL, Headers: map[string]string{}}
	if client == nil {
		res.Error = "nil http client"
		return res
	}
	u, err := url.Parse(targetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		res.Error = "invalid target url"
		return res
	}
	fetch := func(raw string, limit int64) (int, http.Header, []byte, string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return 0, nil, nil, "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, nil, "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
		return resp.StatusCode, resp.Header, body, resp.Proto, nil
	}
	status, hdr, body, proto, err := fetch(targetURL, opts.MaxBodyBytes)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Status, res.Proto, res.FinalURL = status, proto, targetURL
	for k, vs := range hdr {
		res.Headers[k] = strings.Join(vs, ", ")
	}
	ct := hdr.Get("Content-Type")
	bodyText := string(body)
	if len(body) > 64<<10 {
		res.BodySample = string(body[:64<<10])
	} else {
		res.BodySample = bodyText
	}
	res.TechStack = TechStackFingerprint(hdr, bodyText)
	res.Surface = ParseHTMLSurface(targetURL, bodyText)
	res.Title = res.Surface.Title

	seenRoute := map[string]bool{}
	addRoutes := func(rs []CatalogRoute) {
		for _, r := range rs {
			k := r.Method + " " + r.URL + " " + r.Operation
			if seenRoute[k] {
				continue
			}
			seenRoute[k] = true
			res.Routes = append(res.Routes, r)
		}
	}
	addRoutes(ExtractCatalogRoutes(targetURL, bodyText, "html"))

	// Same-origin JS bundles + sourcemaps.
	originHost := strings.ToLower(u.Host)
	fetchedMaps := 0
	for i, script := range res.Surface.Scripts {
		if i >= opts.MaxScripts || ctx.Err() != nil {
			break
		}
		su, err := url.Parse(script)
		if err != nil || !strings.EqualFold(su.Host, originHost) {
			continue
		}
		sstatus, shdr, sbody, _, serr := fetch(script, opts.MaxScriptBytes)
		if serr != nil || sstatus >= 400 {
			continue
		}
		intel := MineJS(script, string(sbody))
		addRoutes(intel.Routes)
		res.FeatureFlags = appendUniqueStrings(res.FeatureFlags, intel.FeatureFlags...)
		res.GraphQLOps = appendUniqueStrings(res.GraphQLOps, intel.GraphQLOps...)
		if intel.SourceMapURL != "" && fetchedMaps < opts.MaxSourceMaps {
			mapURL := intel.SourceMapURL
			if mu, merr := url.Parse(mapURL); merr == nil {
				if su2, uerr := url.Parse(script); uerr == nil {
					mapURL = su2.ResolveReference(mu).String()
				}
			}
			if mu, merr := url.Parse(mapURL); merr == nil && strings.EqualFold(mu.Host, originHost) {
				fetchedMaps++
				res.SourceMaps = append(res.SourceMaps, mapURL)
				if mstatus, _, mbody, _, merr := fetch(mapURL, opts.MaxScriptBytes); merr == nil && mstatus < 400 {
					mi := ParseSourceMap(script, mbody)
					addRoutes(mi.Routes)
					res.FeatureFlags = appendUniqueStrings(res.FeatureFlags, mi.FeatureFlags...)
					res.GraphQLOps = appendUniqueStrings(res.GraphQLOps, mi.GraphQLOps...)
				}
			}
		}
		_ = shdr
	}
	// Common schema/GraphQL paths (only same-origin, bounded).
	for _, p := range []string{"/openapi.json", "/swagger.json", "/api/openapi.json", "/.well-known/openapi.json", "/graphql"} {
		if ctx.Err() != nil {
			break
		}
		raw := u.Scheme + "://" + u.Host + p
		st, _, b, _, ferr := fetch(raw, 256<<10)
		if ferr != nil || st >= 400 || len(b) == 0 {
			continue
		}
		if p == "/graphql" {
			low := strings.ToLower(string(b))
			if strings.Contains(low, "graphql") || strings.Contains(low, "query") {
				addRoutes([]CatalogRoute{{Method: "POST", URL: raw, Protocol: "graphql", Source: "bootstrap", Confidence: "probe"}})
			}
			continue
		}
		rs := ExtractCatalogRoutes(raw, string(b), "openapi")
		if len(rs) > 0 {
			addRoutes(rs)
		} else if strings.Contains(ct, "json") || strings.HasPrefix(strings.TrimSpace(string(b)), "{") {
			addRoutes([]CatalogRoute{{Method: "GET", URL: raw, Protocol: "openapi", Source: "bootstrap", Confidence: "probe"}})
		}
	}
	sort.Strings(res.FeatureFlags)
	sort.Strings(res.GraphQLOps)
	return res
}
