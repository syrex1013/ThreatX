package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/syrex1013/ThreatX/chains"
)

// gapChainsFor computes one-short capability gap chains for this exploration.
func gapChainsFor(t *ToolSet) []chains.GapChain {
	if t == nil || t.ts == nil || t.ts.DB() == nil {
		return nil
	}
	cs, err := chains.ComputeGapChains(context.Background(), t.ts.DB(), t.ts.ID())
	if err != nil {
		return nil
	}
	return cs
}

// gapChainBoostForIntent returns the bounded EV multiplier for an intent that
// addresses a one-short gap chain, plus the matched chain id.
func gapChainBoostForIntent(t *ToolSet, it intentItem) (float64, string) {
	cs := gapChainsFor(t)
	if len(cs) == 0 {
		return 1.0, ""
	}
	text := strings.ToLower(it.Summary + " " + strings.Join(rawJSONStrings(it.Gains), " ") + " " + strings.Join(rawJSONStrings(it.Consumes), " "))
	best := 1.0
	bestID := ""
	for _, c := range cs {
		if len(c.BlockedBy) > 0 || c.EVBoost <= best {
			continue
		}
		needle := strings.ToLower(c.MissingCapability + " " + c.MissingAction)
		matched := false
		for _, tok := range strings.FieldsFunc(needle, func(r rune) bool {
			return r == ':' || r == '_' || r == ' ' || r == '-' || r == ',' || r == '|'
		}) {
			if len(tok) >= 3 && strings.Contains(text, tok) {
				matched = true
				break
			}
		}
		if matched {
			best = c.EVBoost
			bestID = c.ID
		}
	}
	return best, bestID
}

func rawJSONStrings(xs []json.RawMessage) []string {
	out := make([]string, 0, len(xs))
	for _, raw := range xs {
		out = append(out, string(raw))
	}
	return out
}
