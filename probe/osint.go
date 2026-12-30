package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// OSINT recon lookups against a fixed set of public, read-only recon
// providers. These endpoints are third-party infrastructure, not the task
// target, so callers must build the HTTP client WITHOUT the target-scope
// gate (see agent recon_lookup); the allowlist below is the only thing that
// decides where a query may go, which keeps the tool SSRF-safe by
// construction: the worker supplies a domain, never a URL.

const osintMaxBody = 4 << 20 // 4 MiB per provider response

var osintDomainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$`)

// ValidOSINTDomain reports whether q is a plain hostname (no scheme, port,
// path, or IP literal tricks) fit for interpolation into a provider URL.
func ValidOSINTDomain(q string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	q = strings.TrimSuffix(q, ".")
	if q == "" || len(q) > 253 || net.ParseIP(q) != nil || !osintDomainRe.MatchString(q) {
		return false
	}
	for _, label := range strings.Split(q, ".") {
		if len(label) > 63 {
			return false
		}
	}
	return true
}

// OSINTResult is the normalized return of one recon lookup.
type OSINTResult struct {
	Provider string   `json:"provider"`
	Kind     string   `json:"kind"`
	Query    string   `json:"query"`
	Items    []string `json:"items"`
	Note     string   `json:"note,omitempty"`
}

// OSINTLookup runs one bounded read-only recon query. kind is one of
// subdomains, urls, host_search, urlscan, passive_dns; limit is clamped to
// [1,500]. client must be non-nil; callers supply their own transport.
func OSINTLookup(ctx context.Context, client *http.Client, kind, query string, limit int) (*OSINTResult, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	query = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(query, ".")))
	if !ValidOSINTDomain(query) {
		return nil, fmt.Errorf("invalid domain %q", query)
	}

	switch kind {
	case "subdomains":
		return osintSubdomains(ctx, client, query, limit)
	case "urls":
		return osintWayback(ctx, client, query, limit)
	case "host_search":
		return osintHostSearch(ctx, client, query)
	case "urlscan":
		return osintURLScan(ctx, client, query, limit)
	case "passive_dns":
		return osintPassiveDNS(ctx, client, query)
	default:
		return nil, fmt.Errorf("unknown kind %q (subdomains|urls|host_search|urlscan|passive_dns)", kind)
	}
}

func osintGet(ctx context.Context, client *http.Client, rawURL string, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "threatx-recon/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("provider returned HTTP %d (skipped)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("provider returned HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, osintMaxBody))
}

// osintSubdomains queries crt.sh certificate transparency logs, falling back
// to certspotter when crt.sh is unreachable or returns an error page.
func osintSubdomains(ctx context.Context, client *http.Client, domain string, limit int) (*OSINTResult, error) {
	set := map[string]bool{}
	var errs []string

	u := "https://crt.sh/?q=%25." + url.QueryEscape(domain) + "&output=json"
	if body, err := osintGet(ctx, client, u, "application/json"); err == nil {
		var rows []struct {
			NameValue string `json:"name_value"`
		}
		if json.Unmarshal(body, &rows) == nil {
			for _, r := range rows {
				for _, name := range strings.Split(r.NameValue, "\n") {
					name = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "*.")))
					if name != "" && (name == domain || strings.HasSuffix(name, "."+domain)) {
						set[name] = true
					}
				}
			}
		} else {
			errs = append(errs, "crt.sh: unparsable response")
		}
	} else {
		errs = append(errs, "crt.sh: "+err.Error())
	}

	if len(set) == 0 {
		u2 := "https://api.certspotter.com/v1/issuances?domain=" + url.QueryEscape(domain) +
			"&include_subdomains=true&expand=dns_names"
		if body, err := osintGet(ctx, client, u2, "application/json"); err == nil {
			var rows []struct {
				DNSNames []string `json:"dns_names"`
			}
			if json.Unmarshal(body, &rows) == nil {
				for _, r := range rows {
					for _, name := range r.DNSNames {
						name = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "*.")))
						if name != "" && (name == domain || strings.HasSuffix(name, "."+domain)) {
							set[name] = true
						}
					}
				}
			} else {
				errs = append(errs, "certspotter: unparsable response")
			}
		} else {
			errs = append(errs, "certspotter: "+err.Error())
		}
	}

	items := sortedKeys(set)
	if len(items) > limit {
		items = items[:limit]
	}
	res := &OSINTResult{Provider: "crt.sh+certspotter", Kind: "subdomains", Query: domain, Items: items}
	if len(items) == 0 {
		res.Note = "no names found" + joinErrs(errs)
	}
	return res, nil
}

// osintWayback lists archived URLs for the domain from the Wayback Machine
// CDX index — the standard source for forgotten endpoints, parameters, and
// old API versions.
func osintWayback(ctx context.Context, client *http.Client, domain string, limit int) (*OSINTResult, error) {
	u := "https://web.archive.org/cdx/search/cdx?url=" + url.QueryEscape("*."+domain+"/*") +
		"&output=text&fl=original&collapse=urlkey&limit=" + fmt.Sprint(limit) + "&filter=statuscode:200"
	body, err := osintGet(ctx, client, u, "text/plain")
	if err != nil {
		return nil, fmt.Errorf("wayback: %w", err)
	}
	var items []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		items = append(items, line)
		if len(items) >= limit {
			break
		}
	}
	sort.Strings(items)
	res := &OSINTResult{Provider: "wayback", Kind: "urls", Query: domain, Items: items}
	if len(items) == 0 {
		res.Note = "no archived URLs"
	}
	return res, nil
}

// osintHostSearch uses HackerTarget's free hostsearch for quick host->IP
// pairs (a second subdomain source when CT logs are thin).
func osintHostSearch(ctx context.Context, client *http.Client, domain string) (*OSINTResult, error) {
	u := "https://api.hackertarget.com/hostsearch/?q=" + url.QueryEscape(domain)
	body, err := osintGet(ctx, client, u, "text/plain")
	if err != nil {
		return nil, fmt.Errorf("hackertarget: %w", err)
	}
	var items []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "error") {
			continue
		}
		items = append(items, line)
	}
	res := &OSINTResult{Provider: "hackertarget", Kind: "host_search", Query: domain, Items: items}
	if len(items) == 0 {
		res.Note = "no hosts found"
	}
	return res, nil
}

// osintURLScan queries urlscan.io's public search index for pages/scans
// involving the domain — surfaces URLs, IPs, and ASNs seen in the wild.
func osintURLScan(ctx context.Context, client *http.Client, domain string, limit int) (*OSINTResult, error) {
	u := "https://urlscan.io/api/v1/search/?q=domain%3A" + url.QueryEscape(domain) + "&size=" + fmt.Sprint(limit)
	body, err := osintGet(ctx, client, u, "application/json")
	if err != nil {
		return nil, fmt.Errorf("urlscan: %w", err)
	}
	var parsed struct {
		Results []struct {
			Page struct {
				URL string `json:"url"`
			} `json:"page"`
			Task struct {
				URL string `json:"url"`
			} `json:"task"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("urlscan: unparsable response")
	}
	set := map[string]bool{}
	for _, r := range parsed.Results {
		if r.Page.URL != "" {
			set[r.Page.URL] = true
		}
		if r.Task.URL != "" {
			set[r.Task.URL] = true
		}
	}
	items := sortedKeys(set)
	if len(items) > limit {
		items = items[:limit]
	}
	res := &OSINTResult{Provider: "urlscan", Kind: "urlscan", Query: domain, Items: items}
	if len(items) == 0 {
		res.Note = "no scans found"
	}
	return res, nil
}

// osintPassiveDNS queries AlienVault OTX passive DNS for the domain —
// historical resolutions useful for origin-IP discovery behind a CDN.
func osintPassiveDNS(ctx context.Context, client *http.Client, domain string) (*OSINTResult, error) {
	u := "https://otx.alienvault.com/api/v1/indicators/domain/" + url.PathEscape(domain) + "/passive_dns"
	body, err := osintGet(ctx, client, u, "application/json")
	if err != nil {
		if strings.Contains(err.Error(), "(skipped)") {
			return &OSINTResult{
				Provider: "otx", Kind: "passive_dns", Query: domain,
				Note: "OTX unavailable (auth or rate limit); skipped",
			}, nil
		}
		return nil, fmt.Errorf("otx: %w", err)
	}
	var parsed struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
			Address  string `json:"address"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("otx: unparsable response")
	}
	set := map[string]bool{}
	for _, r := range parsed.PassiveDNS {
		if r.Address != "" {
			set[r.Address] = true
		}
	}
	items := sortedKeys(set)
	res := &OSINTResult{Provider: "otx", Kind: "passive_dns", Query: domain, Items: items}
	if len(items) == 0 {
		res.Note = "no passive DNS records"
	}
	return res, nil
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func joinErrs(errs []string) string {
	if len(errs) == 0 {
		return ""
	}
	return " (" + strings.Join(errs, "; ") + ")"
}
