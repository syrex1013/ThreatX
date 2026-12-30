package agent

import (
	"fmt"
	"sort"
	"strings"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/traffic"
)

// honeypotPreflightBlock renders a pre-worker deception warning from the
// stored asset metadata. An empty result means no anchored asset is flagged.
func honeypotPreflightBlock(assets []*db.Asset) string {
	if len(assets) == 0 {
		return ""
	}
	var lines []string
	for _, a := range assets {
		if a == nil {
			continue
		}
		as := traffic.PreWorkerCheck(a.Extra)
		if !as.Detected {
			continue
		}
		name := strings.TrimSpace(a.Domain)
		if name == "" {
			name = strings.TrimSpace(a.URL)
		}
		if name == "" {
			name = strings.TrimSpace(a.IP)
		}
		if name == "" {
			name = fmt.Sprintf("asset#%d", a.ID)
		}
		lines = append(lines, fmt.Sprintf("- %s: %s", name, as.Warning))
	}
	if len(lines) == 0 {
		return ""
	}
	sort.Strings(lines)
	var b strings.Builder
	b.WriteString("PRE-WORKER HONEYPOT GATE: one or more anchored targets are flagged as possible honeypot/deception services. Treat them as decoys first: do not spend the run's budget on deep exploitation. Confirm the signal with at most a couple of targeted checks, record the deception evidence as facts, and stop early.\n")
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}
