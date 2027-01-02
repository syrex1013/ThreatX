package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// Anomaly-first context: render compact structured deltas from recent facts
// (e.g. "param org_id changed response size by +1.8KB and added 4 JSON keys")
// instead of raw request/response bodies.

// deltaFactSubtype is the fact subtype used by probes that record a compact
// response delta for the planner.
const deltaFactSubtype = "response_delta"

// DeltaFromObservations returns a compact human-readable delta string using the
// same fields batch probing records.
func DeltaFromObservations(base, variant ResponseObs) string {
	parts := []string{}
	if base.Status != variant.Status {
		parts = append(parts, fmt.Sprintf("status %d->%d", base.Status, variant.Status))
	}
	if base.Size != variant.Size {
		parts = append(parts, fmt.Sprintf("size %+dB", variant.Size-base.Size))
	}
	if base.JSONKeys != variant.JSONKeys {
		parts = append(parts, fmt.Sprintf("json_keys %+d", variant.JSONKeys-base.JSONKeys))
	}
	if base.LatencyMs > 0 || variant.LatencyMs > 0 {
		if diff := variant.LatencyMs - base.LatencyMs; diff > 100 || diff < -100 {
			parts = append(parts, fmt.Sprintf("latency %+dms", diff))
		}
	}
	if len(parts) == 0 {
		return "no material delta"
	}
	return strings.Join(parts, "; ")
}

// ResponseObs is the minimal observation shape for delta rendering.
type ResponseObs struct {
	Status    int
	Size      int
	LatencyMs int64
	JSONKeys  int
}

// recentDeltasContext renders the most recent delta facts as compact lines for
// the planner's situational block. Returns "" when none exist.
func recentDeltasContext(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	facts, err := ts.ListByKind(db.KindFact, 60)
	if err != nil || len(facts) == 0 {
		return ""
	}
	var lines []string
	for _, f := range facts {
		if f == nil {
			continue
		}
		var p struct {
			Summary string `json:"summary"`
			Delta   string `json:"delta"`
			Subtype string `json:"subtype"`
		}
		if json.Unmarshal(f.Payload, &p) != nil {
			continue
		}
		if p.Subtype != deltaFactSubtype && strings.TrimSpace(p.Delta) == "" {
			continue
		}
		line := strings.TrimSpace(p.Summary)
		if d := strings.TrimSpace(p.Delta); d != "" {
			if line != "" {
				line += " — " + d
			} else {
				line = d
			}
		}
		if line == "" {
			continue
		}
		lines = append(lines, "- "+truncOutput(line, 220))
		if len(lines) >= 8 {
			break
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "### recent response deltas (compact differences over raw logs)\n" + strings.Join(lines, "\n")
}
