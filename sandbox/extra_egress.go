package sandbox

import "os"

// ReadOnlyOSINTDomainSuffixes are third-party recon/read-only hosts workers may
// reach via WebFetch or sandbox egress without widening task target scope.
var ReadOnlyOSINTDomainSuffixes = []string{
	"crt.sh", "certspotter.com", "web.archive.org", "urlscan.io",
	"api.github.com", "github.com", "raw.githubusercontent.com",
	"dns.google", "dns.google.com", "hackertarget.com", "otx.alienvault.com",
}

// ExtraEgressDomains returns global operator-configured domain suffixes merged
// into every task sandbox allowlist (worker egress proxy, WebFetch, browser).
// Set THREATX_SANDBOX_EGRESS_EXTRA_DOMAINS as a comma-separated list on the panel.
func ExtraEgressDomains() []string {
	return ParseCSV(os.Getenv("THREATX_SANDBOX_EGRESS_EXTRA_DOMAINS"))
}
