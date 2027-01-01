package agent

import (
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/syrex1013/ThreatX/db"
)

const (
	intentChurnPrefixMin  = 80
	intentChurnJaccardMin = 0.55
	intentChurnTrigramMin = 0.60
)

var intentChurnBoilerplate = regexp.MustCompile(`(?i)^(resume|continue|re-dispatch|follow up open coverage gap)\s*:\s*`)

var intentChurnRiskTokens = []string{
	"idor", "race", "subdomain", "wordpress", "posthog", "sqli", "rce", "signing-key", "signing", "xss", "ssrf",
	"oauth", "jwt", "csrf", "auth", "api", "graphql", "lfi", "ssti", "smuggling", "cache", "invite", "signup",
}

// normalizeIntentChurnSummary lowercases and collapses whitespace/punctuation
// so planner rephrasings of the same probe fingerprint identically.
func normalizeIntentChurnSummary(s string) string {
	s = intentChurnBoilerplate.ReplaceAllString(strings.TrimSpace(s), "")
	if i := strings.Index(s, "(serves goal"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if i := strings.Index(s, "(#"); i >= 0 && strings.Contains(s[i:], "died") {
		s = strings.TrimSpace(s[:i])
	}
	s = strings.ToLower(s)
	var b strings.Builder
	prevSpace := false
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' {
			b.WriteRune(r)
			prevSpace = false
			continue
		}
		if !prevSpace {
			b.WriteByte(' ')
			prevSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}

func intentChurnAssetKey(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	sorted := append([]int64(nil), ids...)
	slices.Sort(sorted)
	var b strings.Builder
	for i, id := range sorted {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatInt(id, 10))
	}
	return b.String()
}

func intentChurnTokens(s string) map[string]bool {
	out := map[string]bool{}
	for _, tok := range strings.Fields(s) {
		if len(tok) >= 3 {
			out[tok] = true
		}
	}
	return out
}

func intentChurnJaccard(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	var inter int
	for k := range a {
		if b[k] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func intentChurnTrigrams(s string) map[string]int {
	if len(s) < 3 {
		return nil
	}
	out := map[string]int{}
	for i := 0; i+3 <= len(s); i++ {
		out[s[i:i+3]]++
	}
	return out
}

func intentChurnTrigramSimilarity(a, b string) float64 {
	ta, tb := intentChurnTrigrams(a), intentChurnTrigrams(b)
	if len(ta) == 0 || len(tb) == 0 {
		return 0
	}
	var inter int
	for k, va := range ta {
		if vb, ok := tb[k]; ok {
			inter += min(va, vb)
		}
	}
	total := 0
	for _, v := range ta {
		total += v
	}
	for _, v := range tb {
		total += v
	}
	if total == 0 {
		return 0
	}
	return 2 * float64(inter) / float64(total)
}

func intentChurnExtractHosts(s string) map[string]bool {
	hosts := map[string]bool{}
	for _, tok := range strings.Fields(strings.ReplaceAll(s, "/", " ")) {
		if strings.Contains(tok, ".") && !strings.Contains(tok, "..") {
			tok = strings.Trim(tok, ".,;:")
			if i := strings.IndexByte(tok, ':'); i > 0 {
				tok = tok[:i]
			}
			if len(tok) > 3 {
				hosts[strings.ToLower(tok)] = true
			}
		}
	}
	return hosts
}

func intentChurnHasRisk(tokens map[string]bool) map[string]bool {
	hit := map[string]bool{}
	for tok := range tokens {
		for _, risk := range intentChurnRiskTokens {
			if tok == risk || strings.Contains(tok, risk) {
				hit[risk] = true
			}
		}
	}
	return hit
}

func intentChurnRiskOverlap(a, b string) bool {
	ha, hb := intentChurnHasRisk(intentChurnTokens(a)), intentChurnHasRisk(intentChurnTokens(b))
	for risk := range ha {
		if hb[risk] {
			return true
		}
	}
	return false
}

func intentChurnHostsOverlap(a, b string) bool {
	ha, hb := intentChurnExtractHosts(a), intentChurnExtractHosts(b)
	if len(ha) == 0 || len(hb) == 0 {
		return false
	}
	for h := range ha {
		if hb[h] {
			return true
		}
	}
	return false
}

func intentChurnSummariesMatch(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	if n >= intentChurnPrefixMin && a[:intentChurnPrefixMin] == b[:intentChurnPrefixMin] {
		return true
	}
	if len(a) < intentChurnPrefixMin || len(b) < intentChurnPrefixMin {
		if !intentChurnHostsOverlap(a, b) || !intentChurnRiskOverlap(a, b) {
			return false
		}
	} else if !intentChurnHostsOverlap(a, b) {
		return false
	}
	ta, tb := intentChurnTokens(a), intentChurnTokens(b)
	j := intentChurnJaccard(ta, tb)
	tg := intentChurnTrigramSimilarity(a, b)
	if j >= intentChurnJaccardMin || tg >= intentChurnTrigramMin {
		return true
	}
	if intentChurnRiskOverlap(a, b) && math.Max(j, tg) >= 0.40 {
		return true
	}
	return false
}

func intentChurnStateWatched(state string) bool {
	switch state {
	case "done", "exhausted", "blocked", "open", "running", "paused":
		return true
	default:
		return false
	}
}

func intentPayloadAssetIDs(payload map[string]any) []int64 {
	raw, ok := payload["asset_ids"]
	if !ok {
		return nil
	}
	switch v := raw.(type) {
	case []any:
		out := make([]int64, 0, len(v))
		for _, x := range v {
			switch n := x.(type) {
			case float64:
				if int64(n) > 0 {
					out = append(out, int64(n))
				}
			case int64:
				if n > 0 {
					out = append(out, n)
				}
			case json.Number:
				if i, err := n.Int64(); err == nil && i > 0 {
					out = append(out, i)
				}
			}
		}
		return out
	case []float64:
		out := make([]int64, 0, len(v))
		for _, n := range v {
			if int64(n) > 0 {
				out = append(out, int64(n))
			}
		}
		return out
	default:
		return nil
	}
}

func intentChurnAssetsBlockDuplicate(newAssets, priorAssets string, norm, prior string) bool {
	if newAssets == "" || priorAssets == "" {
		return false
	}
	if newAssets == priorAssets {
		return false
	}
	return !intentChurnHostsOverlap(norm, prior)
}

func intentChurnNovelEvidence(it intentItem, prior *db.Node, ts *db.ExplorationStore) bool {
	if strings.TrimSpace(it.ReopenReason) != "" {
		return true
	}
	if strings.TrimSpace(it.NewEvidence) != "" {
		return true
	}
	parents := pidList(it.ParentIDs)
	if len(parents) == 0 || prior == nil || ts == nil {
		return false
	}
	priorDone, ok, _ := ts.NodeCompletedAt(prior.ID)
	if !ok {
		priorDone = prior.CreatedAt
	}
	for _, pid := range parents {
		n, err := ts.GetNode(pid)
		if err != nil || n == nil {
			continue
		}
		if n.CreatedAt.After(priorDone) {
			return true
		}
	}
	return false
}
