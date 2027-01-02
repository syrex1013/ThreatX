package db

import (
	"sort"
	"strings"

	"github.com/syrex1013/ThreatX/knowledge"
)

// CoverageSuggestion is one prioritized next test family for a task.
type CoverageSuggestion struct {
	Priority       int    `json:"priority"`
	RiskArea       string `json:"risk_area"`
	TechniqueID    string `json:"technique_id,omitempty"`
	TechniqueName  string `json:"technique_name,omitempty"`
	Rationale      string `json:"rationale"`
	ProposedIntent string `json:"proposed_intent"`
}

// CoverageAdvice is the blind-spot advisor output for one task.
type CoverageAdvice struct {
	TaskID          int64                 `json:"task_id"`
	Completeness    *CoverageCompleteness `json:"completeness,omitempty"`
	FindingsByClass map[string]int        `json:"findings_by_class"`
	Covered         []string              `json:"covered_risk_areas"`
	Unexamined      []string              `json:"unexamined"`
	Gaps            []CoverageGap         `json:"gaps"`
	Suggestions     []CoverageSuggestion  `json:"suggestions"`
	HighEVNext      []CoverageSuggestion  `json:"high_ev_next"`
}

func advisorTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
}

func tokensOverlap(tokens []string, hay string) bool {
	for _, t := range tokens {
		if len(t) >= 4 && strings.Contains(hay, t) {
			return true
		}
	}
	return false
}

// CoverageAdvice combines the task's coverage ledger with the embedded WSTG
// taxonomy to surface unexamined mandatory classes, follow-ups, and untested
// technique families, prioritized into high-EV next steps.
func (s *AssetStore) CoverageAdvice(taskID int64) (*CoverageAdvice, error) {
	ledger, err := s.CoverageLedger(taskID)
	if err != nil {
		return nil, err
	}
	out := &CoverageAdvice{
		TaskID: taskID, Completeness: ledger.Completeness, FindingsByClass: ledger.FindingsByClass,
		Unexamined: ledger.Unexamined, Gaps: ledger.Gaps,
		Covered: []string{}, Suggestions: []CoverageSuggestion{}, HighEVNext: []CoverageSuggestion{},
	}
	covered := map[string]bool{}
	var coveredHay []string
	for _, e := range ledger.Entries {
		ra := strings.ToLower(strings.TrimSpace(e.RiskArea))
		if ra != "" && !covered[ra] {
			covered[ra] = true
			out.Covered = append(out.Covered, ra)
		}
		coveredHay = append(coveredHay, ra+" "+strings.ToLower(e.Surface))
	}
	sort.Strings(out.Covered)
	hay := strings.Join(coveredHay, " | ")

	for _, class := range ledger.Unexamined {
		out.Suggestions = append(out.Suggestions, CoverageSuggestion{
			Priority: 9, RiskArea: class,
			Rationale:      "mandatory risk class has no recorded coverage entry",
			ProposedIntent: "Run " + class + " tests on the in-scope surfaces and record the outcome with record_coverage (evidence required).",
		})
	}
	for _, g := range ledger.Gaps {
		reason := "coverage gap: " + g.Kind
		if g.Surface != "" {
			reason += " on " + g.Surface
		}
		out.Suggestions = append(out.Suggestions, CoverageSuggestion{
			Priority: 8, RiskArea: g.RiskArea,
			Rationale:      reason,
			ProposedIntent: "Close coverage gap (" + g.Kind + ") for risk area " + g.RiskArea + " on the in-scope surfaces and record evidence.",
		})
	}
	if pack, err := knowledge.Default(); err == nil && pack != nil {
		for _, e := range pack.Entries("wstg") {
			name := strings.TrimSpace(e.Name)
			if name == "" {
				continue
			}
			cats := strings.Join(e.Category, " ")
			toks := advisorTokens(name + " " + cats)
			if covered[strings.ToLower(e.ID)] || tokensOverlap(toks, hay) {
				continue
			}
			low := strings.ToLower(name + " " + cats)
			prio := 5
			if strings.Contains(low, "injection") || strings.Contains(low, "authentication") || strings.Contains(low, "authorization") || strings.Contains(low, "access") || strings.Contains(low, "session") || strings.Contains(low, "ssrf") || strings.Contains(low, "upload") {
				prio = 7
			}
			risk := name
			if len(e.Category) > 0 && strings.TrimSpace(e.Category[0]) != "" {
				risk = strings.ToLower(strings.TrimSpace(e.Category[0]))
			}
			out.Suggestions = append(out.Suggestions, CoverageSuggestion{
				Priority: prio, RiskArea: risk, TechniqueID: e.ID, TechniqueName: name,
				Rationale:      "no coverage ledger entry references this WSTG technique family",
				ProposedIntent: "Test " + e.ID + " (" + name + ") on the task's in-scope surfaces and record coverage with evidence.",
			})
			if len(out.Suggestions) >= 60 {
				break
			}
		}
	}
	sort.SliceStable(out.Suggestions, func(i, j int) bool {
		if out.Suggestions[i].Priority != out.Suggestions[j].Priority {
			return out.Suggestions[i].Priority > out.Suggestions[j].Priority
		}
		return out.Suggestions[i].RiskArea < out.Suggestions[j].RiskArea
	})
	if len(out.Suggestions) > 40 {
		out.Suggestions = out.Suggestions[:40]
	}
	if len(out.Suggestions) > 5 {
		out.HighEVNext = append(out.HighEVNext, out.Suggestions[:5]...)
	} else {
		out.HighEVNext = append(out.HighEVNext, out.Suggestions...)
	}
	return out, nil
}
