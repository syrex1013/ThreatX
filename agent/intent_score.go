package agent

import (
	"encoding/json"
	"math"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// IntentScoreFactors is the deterministic expected-value decomposition for one
// queued intent:
//
//	EV = potential_severity * surface_novelty * anomaly_signal / estimated_token_cost
//
// It lets the planner/dispatcher rank work without another LLM round.
type IntentScoreFactors struct {
	PotentialSeverity float64 `json:"potential_severity"`
	SurfaceNovelty    float64 `json:"surface_novelty"`
	AnomalySignal     float64 `json:"anomaly_signal"`
	EstimatedTokens   int     `json:"estimated_token_cost"`
	EV                float64 `json:"ev"`
	EVPriority        int     `json:"ev_priority"`
	Decay             int     `json:"decay"`
	EVBoost           float64 `json:"ev_boost,omitempty"`
	GapChainBoost     float64 `json:"gap_chain_boost,omitempty"`
	PrecisionBias     float64 `json:"precision_bias,omitempty"`
	GapChainID        string  `json:"gap_chain_id,omitempty"`
}

// intentSeverityKeywords maps risk vocabulary to a 1..4 potential severity.
var intentSeverityKeywords = []struct {
	weight  float64
	phrases []string
}{
	{4.0, []string{"rce", "remote code execution", "command injection", "deserialization", "auth bypass", "authentication bypass", "privilege escalation", "account takeover", "admin takeover", "sql injection", "sqli", "metadata"}},
	{3.0, []string{"idor", "bola", "ssrf", "xxe", "unrestricted upload", "file upload", "jwt", "oauth", "race", "ssti", "path traversal", "lfi", "broken access", "mass assignment", "session fixation"}},
	{2.0, []string{"xss", "csrf", "cors", "open redirect", "info leak", "information disclosure", "exposure", "graphql", "prototype pollution", "cache poisoning"}},
	{1.0, []string{"recon", "fingerprint", "enumerate", "discover", "map "}},
}

func intentPotentialSeverity(summary string) float64 {
	low := strings.ToLower(summary)
	best := 1.5
	for _, group := range intentSeverityKeywords {
		for _, p := range group.phrases {
			if strings.Contains(low, p) {
				if group.weight > best {
					best = group.weight
				}
				break
			}
		}
	}
	return best
}

func intentEstimatedTokenCost(summary string) int {
	words := len(strings.Fields(summary))
	cost := 800 + words*70
	low := strings.ToLower(summary)
	if strings.Contains(low, "chain") || strings.Contains(low, "race") || strings.Contains(low, "fuzz") || strings.Contains(low, "batch") {
		cost += 500
	}
	if cost < 400 {
		cost = 400
	}
	if cost > 8000 {
		cost = 8000
	}
	return cost
}

func intentSurfaceNovelty(summary string, prior []*db.Node) float64 {
	hosts := intentChurnExtractHosts(strings.ToLower(summary))
	if len(hosts) == 0 {
		return 0.75
	}
	counts := map[string]int{}
	for _, n := range prior {
		if n == nil || n.Kind != db.KindIntent {
			continue
		}
		var p struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(n.Payload, &p) != nil || p.Summary == "" {
			continue
		}
		for h := range intentChurnExtractHosts(strings.ToLower(p.Summary)) {
			counts[h]++
		}
	}
	maxPrior := 0
	for h := range hosts {
		if counts[h] > maxPrior {
			maxPrior = counts[h]
		}
	}
	novelty := 1.0 / (1.0 + 0.5*float64(maxPrior))
	if novelty < 0.1 {
		novelty = 0.1
	}
	return math.Round(novelty*100) / 100
}

var intentAnomalyKeywords = []string{
	"delta", "anomal", "unexpected", "reflected", "bypass", "different response",
	"size changed", "latency", "hash changed", "leaked", "new key", "status 200",
	"status 500", "callback", "outlier", "canary", "unencoded",
}

func intentAnomalySignal(summary string, recentFacts []*db.Node) float64 {
	low := strings.ToLower(summary)
	sig := 0.5
	for _, kw := range intentAnomalyKeywords {
		if strings.Contains(low, kw) {
			sig += 0.2
		}
	}
	hosts := intentChurnExtractHosts(low)
	for _, n := range recentFacts {
		if n == nil || n.Kind != db.KindFact {
			continue
		}
		var p struct {
			Summary string `json:"summary"`
			Delta   string `json:"delta"`
		}
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		factLow := strings.ToLower(p.Summary + " " + p.Delta)
		if !strings.Contains(factLow, "anomal") && !strings.Contains(factLow, "delta") && !strings.Contains(factLow, "reflected") && !strings.Contains(factLow, "unexpected") {
			continue
		}
		if len(hosts) == 0 || intentChurnHostsOverlap(low, factLow) {
			sig += 0.15
			break
		}
	}
	if sig < 0.3 {
		sig = 0.3
	}
	if sig > 2.0 {
		sig = 2.0
	}
	return math.Round(sig*100) / 100
}

// scoreIntentEV computes the deterministic expected-value score.
func scoreIntentEV(summary string, novelty, anomaly float64, tokenCost int) float64 {
	if novelty <= 0 {
		novelty = 0.1
	}
	if anomaly <= 0 {
		anomaly = 0.3
	}
	if tokenCost < 1 {
		tokenCost = 1
	}
	ev := intentPotentialSeverity(summary) * novelty * anomaly / (float64(tokenCost) / 1000.0)
	return math.Round(ev*1000) / 1000
}

func intentEVPriority(ev float64) int {
	p := int(math.Round(ev*2.5)) + 2
	if p < 1 {
		p = 1
	}
	if p > 10 {
		p = 10
	}
	return p
}

// combineIntentPriority blends the planner's explicit priority with the
// deterministic EV priority. A missing planner priority takes the EV value.
func combineIntentPriority(plannerPriority, evPriority int) int {
	if plannerPriority <= 0 {
		return evPriority
	}
	if plannerPriority > 10 {
		plannerPriority = 10
	}
	p := (plannerPriority + evPriority + 1) / 2
	if p < 1 {
		p = 1
	}
	if p > 10 {
		p = 10
	}
	return p
}

// intentDecayFromHistory lowers priority when the same host/angle already hit
// repeated 403/404/WAF/identical-response dead ends.
func intentDecayFromHistory(summary string, dead []db.FailedAngle, prior []*db.Node, recentFacts []*db.Node) int {
	hosts := intentChurnExtractHosts(strings.ToLower(summary))
	risk := intentChurnHasRisk(intentChurnTokens(strings.ToLower(summary)))
	decay := 0
	for _, f := range dead {
		if len(hosts) > 0 && f.Host != "" && !hostMatches(f.Host, mapKeys(hosts)) {
			continue
		}
		text := strings.ToLower(f.Angle + " " + f.Reason)
		if strings.Contains(text, "403") || strings.Contains(text, "404") || strings.Contains(text, "429") ||
			strings.Contains(text, "identical") || strings.Contains(text, "constant") ||
			strings.Contains(text, "blocked") || strings.Contains(text, "waf") || strings.Contains(text, "cloudflare") {
			decay++
		}
		if decay >= 3 {
			break
		}
	}
	for _, n := range recentFacts {
		if n == nil || n.Kind != db.KindFact {
			continue
		}
		var gp struct {
			Subtype string `json:"subtype"`
			Host    string `json:"host"`
			Status  int    `json:"status"`
		}
		if json.Unmarshal(n.Payload, &gp) != nil || gp.Subtype != db.FactSubtypeGateConstant {
			continue
		}
		if len(hosts) > 0 && gp.Host != "" && !hostMatches(gp.Host, mapKeys(hosts)) {
			continue
		}
		if gp.Status == 403 || gp.Status == 404 || gp.Status == 429 || gp.Status == 200 || gp.Status == 302 {
			decay++
		}
		if decay >= 3 {
			break
		}
	}
	if decay == 0 {
		for _, n := range prior {
			if n == nil || n.Kind != db.KindIntent {
				continue
			}
			if n.State != "done" && n.State != "exhausted" && n.State != "blocked" {
				continue
			}
			var p map[string]any
			if json.Unmarshal(n.Payload, &p) != nil {
				continue
			}
			summ, _ := p["summary"].(string)
			if summ == "" {
				continue
			}
			if len(hosts) > 0 && !intentChurnHostsOverlap(strings.ToLower(summary), strings.ToLower(summ)) {
				continue
			}
			if len(risk) > 0 && !intentChurnRiskOverlap(strings.ToLower(summary), strings.ToLower(summ)) {
				continue
			}
			status := intFromAny(p["http_status"])
			if status == 403 || status == 404 || status == 429 {
				decay++
			}
			if _, ok := p["response_hash"].(string); ok && n.State == "exhausted" {
				decay++
			}
			if decay >= 3 {
				break
			}
		}
	}
	if decay > 3 {
		decay = 3
	}
	return decay
}

func intFromAny(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	default:
		return 0
	}
}

func mapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// applyIntentScore computes the EV factors, blends priority and applies
// dead-end decay to one intent about to be created. It returns the factors and
// the adjusted priority.
func applyIntentScore(it *intentItem, prior []*db.Node, dead []db.FailedAngle, recentFacts []*db.Node, boosts ...float64) (IntentScoreFactors, int) {
	sev := intentPotentialSeverity(it.Summary)
	novelty := intentSurfaceNovelty(it.Summary, prior)
	anomaly := intentAnomalySignal(it.Summary, recentFacts)
	cost := intentEstimatedTokenCost(it.Summary)
	ev := scoreIntentEV(it.Summary, novelty, anomaly, cost)
	gapBoost, precisionBias := 1.0, 1.0
	if len(boosts) > 0 && boosts[0] > 0 {
		gapBoost = boosts[0]
	}
	if len(boosts) > 1 && boosts[1] > 0 {
		precisionBias = boosts[1]
		if precisionBias < 0.7 {
			precisionBias = 0.7
		}
		if precisionBias > 1.3 {
			precisionBias = 1.3
		}
	}
	boost := gapBoost * precisionBias
	if boost < 0.5 {
		boost = 0.5
	}
	if boost > 2.0 {
		boost = 2.0
	}
	if boost != 1.0 {
		ev = applyEVMultiplier(ev, boost)
	}
	evPri := intentEVPriority(ev)
	plannerPri := it.Priority
	if plannerPri == 0 {
		plannerPri = 5
	}
	pri := combineIntentPriority(plannerPri, evPri)
	decay := intentDecayFromHistory(it.Summary, dead, prior, recentFacts)
	pri -= decay
	if pri < 1 {
		pri = 1
	}
	if pri > 10 {
		pri = 10
	}
	return IntentScoreFactors{
		PotentialSeverity: sev, SurfaceNovelty: novelty, AnomalySignal: anomaly,
		EstimatedTokens: cost, EV: ev, EVPriority: evPri, Decay: decay, EVBoost: boost,
		GapChainBoost: gapBoost, PrecisionBias: precisionBias,
	}, pri
}
