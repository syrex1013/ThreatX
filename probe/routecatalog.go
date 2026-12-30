package probe

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// CatalogRoute is one endpoint extracted from a JS bundle, HTML page, or OpenAPI document.
type CatalogRoute struct {
	Method     string `json:"method"`
	URL        string `json:"url"`
	Protocol   string `json:"protocol"`
	Operation  string `json:"operation,omitempty"`
	Source     string `json:"source"`
	Confidence string `json:"confidence"`
}

var (
	jsAbsURL    = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+`)
	jsPathLit   = regexp.MustCompile(`["'](/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{2,})["']`)
	openAPIPath = regexp.MustCompile(`(?m)^  (/[^:\s]+):\s*$`)
)

// ExtractCatalogRoutes pulls candidate routes from response text. origin is the
// page URL used to resolve relative paths. The extractor is heuristic: callers
// store confidence rather than treating a hit as a confirmed endpoint.
func ExtractCatalogRoutes(origin, body, source string) []CatalogRoute {
	seen := map[string]bool{}
	var out []CatalogRoute
	add := func(method, raw, protocol, operation, confidence string) {
		raw = strings.TrimRight(strings.TrimSpace(raw), ".,);'\"")
		if raw == "" {
			return
		}
		resolved := raw
		if strings.HasPrefix(raw, "/") {
			base, err := url.Parse(origin)
			if err != nil || base.Scheme == "" || base.Host == "" {
				return
			}
			resolved = base.Scheme + "://" + base.Host + raw
		}
		u, err := url.Parse(resolved)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		if method == "" {
			method = "GET"
		}
		key := method + " " + u.Scheme + "://" + u.Host + u.Path + " " + operation
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, CatalogRoute{
			Method: method, URL: u.Scheme + "://" + u.Host + u.Path,
			Protocol: protocol, Operation: operation, Source: source, Confidence: confidence,
		})
	}

	trim := strings.TrimSpace(body)
	if strings.HasPrefix(trim, "{") {
		var doc map[string]any
		if json.Unmarshal([]byte(trim), &doc) == nil {
			if paths, ok := doc["paths"].(map[string]any); ok {
				for path, rawOps := range paths {
					ops, _ := rawOps.(map[string]any)
					if len(ops) == 0 {
						add("GET", path, "openapi", "", "openapi")
						continue
					}
					for method := range ops {
						switch strings.ToUpper(method) {
						case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
							add(strings.ToUpper(method), path, "openapi", method, "openapi")
						}
					}
				}
				return out
			}
		}
	}

	for _, m := range jsAbsURL.FindAllString(body, 80) {
		add("GET", m, "http", "", "js")
	}
	for _, m := range jsPathLit.FindAllStringSubmatch(body, 80) {
		if len(m) > 1 && !strings.HasPrefix(m[1], "//") {
			add("GET", m[1], "http", "", "js")
		}
	}
	for _, m := range openAPIPath.FindAllStringSubmatch(body, 40) {
		if len(m) > 1 {
			add("GET", m[1], "openapi", "", "openapi")
		}
	}
	return out
}

// DeadHostReason classifies an unreachable observation. Empty means the host is not dead.
func DeadHostReason(dnsErr string, status int, body string) string {
	lowErr := strings.ToLower(dnsErr)
	if strings.Contains(lowErr, "no such host") || strings.Contains(lowErr, "nxdomain") {
		return "nxdomain"
	}
	lowBody := strings.ToLower(body)
	if status == 530 || strings.Contains(lowBody, "error 1016") || strings.Contains(lowBody, "cf-1016") || strings.Contains(lowBody, "origin dns error") {
		return "cf-1016"
	}
	return ""
}
