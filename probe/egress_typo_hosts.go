package probe

import "strings"

// KnownBadProbeHosts maps frequently mistyped or retired hostnames to a short
// reason so egress can fail fast instead of burning proxy turns.
var KnownBadProbeHosts = map[string]string{
	"birmart.com":           "likely typo for bitmart.com",
	"api-cloud.bitmart.com": "retired or non-existent BitMart hostname",
	"notify.coin.space":     "dead or out-of-scope Coinomi notify host",
}

// KnownBadProbeHost reports whether host is a denied typo/dead host.
func KnownBadProbeHost(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", false
	}
	reason, ok := KnownBadProbeHosts[host]
	return reason, ok
}