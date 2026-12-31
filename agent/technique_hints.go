package agent

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/knowledge"
)

// techniqueBlockForWorker renders a compact "technique hints" block for the
// worker system tail: the top knowledge-pack entries (OWASP WSTG / CWE / ATT&CK)
// that carry a technique overlay (test vectors + false-positive guards) and match
// the intent summary or the task's goal vulnclasses. It is the deterministic half
// of the technique overlay — knowledge_lookup stays available for deeper lookups.
// Returns "" when nothing matches; never fails the run.
func techniqueBlockForWorker(intent *db.Node, ts *db.ExplorationStore) string {
	if intent == nil {
		return ""
	}
	pack, err := knowledge.Default()
	if err != nil || pack == nil {
		return ""
	}
	return techniqueBlockFromPack(pack, intentSummaryOf(intent), goalVulnclasses(ts), 3)
}

// goalVulnclasses collects the vulnclass values of the task's goal nodes.
func goalVulnclasses(ts *db.ExplorationStore) []string {
	if ts == nil {
		return nil
	}
	goals, err := ts.ListByKind(db.KindGoal, 200)
	if err != nil {
		return nil
	}
	var out []string
	for _, g := range goals {
		var p struct {
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(g.Payload, &p)
		if p.VulnClass != "" {
			out = append(out, p.VulnClass)
		}
	}
	return out
}

// techniqueBlockFromPack is the pure form used by tests.
func techniqueBlockFromPack(pack *knowledge.Pack, summary string, vulnclasses []string, limit int) string {
	if pack == nil || strings.TrimSpace(summary) == "" && len(vulnclasses) == 0 {
		return ""
	}
	hits := pack.RankTechniques(summary, vulnclasses, limit)
	if len(hits) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\nTechnique hints for this intent (OWASP WSTG / CWE / ATT&CK — apply the vectors and check the false-positive guards before recording a finding; knowledge_lookup has the full entry):")
	for _, h := range hits {
		b.WriteString("\n- " + h.ID + " " + clipTechnique(h.Name, 90))
		for i, v := range h.Vectors {
			if i >= 2 {
				break
			}
			b.WriteString("\n  vector: " + clipTechnique(v, 180))
		}
		for i, g := range h.FpGuards {
			if i >= 2 {
				break
			}
			b.WriteString("\n  fp_guard: " + clipTechnique(g, 180))
		}
	}
	return b.String()
}

func clipTechnique(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= n {
		return s
	}
	return strings.TrimSpace(s[:n-int(6)]) + " … " + strconv.Itoa(len(s))
}
