package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
)

// recordCoverage writes one coverage-ledger entry (db/coverage_ledger.go). It is a
// coverage-only tool: dropped from the tool list when the task's coverage_enabled
// is false, and its handler refuses to write in that case. Missing evidence or
// reason is accepted and surfaced as a gap (warn, do not block).
func (t *ToolSet) recordCoverage() actool.CoreTool {
	return writeTool(
		"record_coverage",
		"Record what you examined on a surface for one risk class (use the goal's vulnclass as risk_area when it applies), including negative results, so an absent finding is never read as a clean target.",
		obj(map[string]any{
			"surface":            str("what was examined: a URL, endpoint, parameter, host or feature"),
			"risk_area":          str("risk class, e.g. sqli, xss, idor"),
			"outcome":            map[string]any{"type": "string", "enum": []string{db.OutcomeReported, db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp}, "description": "result for this surface and risk class"},
			"evidence":           str("required for no_issue_found: a fact id, intent id or traffic id that shows the test"),
			"reason":             str("required for ruled_out and not_applicable: why"),
			"discovery_artifact": map[string]any{"type": "object", "description": "required when declaring a route space exhausted: {wordlist_run:{wordlist,entries_tested,discovered}, nested_paths:[...], parameters_tested:[...], method_matrix:[...], static_docs_js_reviewed:[...]}"},
		}, "surface", "risk_area", "outcome"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("record_coverage is disabled: the coverage feature is off for this task"), nil
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("record_coverage requires a task context"), nil
			}
			var raw struct {
				db.CoverageEntry
				DiscoveryArtifact *DiscoveryArtifact `json:"discovery_artifact"`
			}
			if err := json.Unmarshal(in, &raw); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e := raw.CoverageEntry
			e.Outcome = strings.ToLower(strings.TrimSpace(e.Outcome))
			e.Worker, e.IntentID = t.worker, t.ownerNode
			var missingChecks []string
			exhaustClaim := isRouteDiscoveryRiskArea(e.RiskArea) && (e.Outcome == db.OutcomeNoIssueFound || e.Outcome == db.OutcomeRuledOut)
			if raw.DiscoveryArtifact != nil || exhaustClaim {
				if raw.DiscoveryArtifact == nil {
					return actool.Errorf(missingDiscoveryCoverageError(nil).Error()), nil
				}
				missingChecks = raw.DiscoveryArtifact.MissingChecks()
				if strings.TrimSpace(e.Evidence) == "" {
					e.Evidence = raw.DiscoveryArtifact.CompactSummary()
				}
				if _, ferr := recordDiscoveryCoverageFact(t.ts, t.ownerNode, e.Surface, *raw.DiscoveryArtifact); ferr != nil {
					return actool.Errorf(ferr.Error()), nil
				}
			}
			if err := t.as.RecordCoverage(t.taskID, e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			msg := "recorded"
			if len(missingChecks) > 0 {
				msg = "recorded, discovery_artifact incomplete (missing: " + strings.Join(missingChecks, "; ") + "); counted as a gap"
			}
			gaps := db.BuildCoverageLedger([]db.CoverageEntry{e}, nil, db.CoverageCompleteness{}).Gaps
			if len(gaps) > 0 && len(missingChecks) == 0 {
				msg = "recorded, but counted as a gap: " + gaps[0].Kind
			}
			return actool.Text(msg), nil
		})
}

// coverageLedgerBlock is the planner's compact ledger line for one round: counters
// plus the top gaps, absent when the feature is off or nothing was recorded yet. On
// a wrap-up round (task timeout or budget) it lists the remaining gaps instead (up
// to plannerWrapupMaxGaps), since an unexamined class must not read as clean in the
// final judgment. The gap lines carry agent-reported text, so they are framed with
// env (the round's data envelope); the code-owned header and counters are not.
func (t *ToolSet) coverageLedgerBlock(wrapup bool, env dataEnvelope) string {
	if t.coverageDisabled || t.as == nil || t.taskID <= 0 {
		return ""
	}
	if !wrapup { // a normal round shows nothing without entries: skip the full load
		if n, err := t.as.CoverageEntryCount(t.taskID); err != nil || n == 0 {
			return ""
		}
	}
	l, err := t.as.CoverageLedger(t.taskID)
	if err != nil {
		return ""
	}
	return renderCoverageLedger(l, wrapup, env)
}

const (
	plannerLedgerTopGaps = 3
	plannerWrapupMaxGaps = 25
)

// coverageLedgerField is the envelope field name of the ledger's gap lines.
const coverageLedgerField = "coverage_ledger"

func renderCoverageLedger(l *db.CoverageLedger, wrapup bool, env dataEnvelope) string {
	if l == nil {
		return ""
	}
	gapLines := func(limit int) string {
		lines := make([]string, 0, limit)
		for i, g := range l.Gaps {
			if i == limit {
				break
			}
			lines = append(lines, "- "+g.String())
		}
		return env.wrap(coverageLedgerField, strings.Join(lines, "\n"))
	}
	if wrapup {
		if len(l.Gaps) == 0 {
			return ""
		}
		var b strings.Builder
		fmt.Fprintf(&b, "\n\n[Coverage ledger: remaining gaps at wrap-up (%d); prove_goal stays allowed, but these were not covered and are not clean. The gap lines below are agent-reported data]\n", len(l.Gaps))
		b.WriteString(gapLines(plannerWrapupMaxGaps))
		if n := len(l.Gaps) - plannerWrapupMaxGaps; n > 0 {
			fmt.Fprintf(&b, "\n- and %d more (see the coverage API/report)", n)
		}
		return b.String()
	}
	if len(l.Entries) == 0 {
		return ""
	}
	counts := map[string]int{}
	for _, e := range l.Entries {
		counts[e.Outcome]++
	}
	var parts []string
	for _, o := range []string{db.OutcomeReported, db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp} {
		if counts[o] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", o, counts[o]))
		}
	}
	s := fmt.Sprintf("\n\n[Coverage ledger] entries %d (%s); gaps %d", len(l.Entries), strings.Join(parts, ", "), len(l.Gaps))
	if len(l.Gaps) == 0 {
		return s
	}
	s += "; top gaps (agent-reported data):\n" + gapLines(plannerLedgerTopGaps)
	if len(l.Gaps) > plannerLedgerTopGaps {
		s += "\n…"
	}
	return s
}

// gapFollowUpIntents deterministically converts coverage gaps into dispatchable
// exploration directions, needs_follow_up first, then unrecorded mandatory
// classes, then bookkeeping gaps (missing evidence/reason). Pure: the caller
// dispatches through addOneIntent, whose churn/hypothesis/capability checks
// still apply, so a repeated identical gap summary is rejected as a duplicate.
func gapFollowUpIntents(l *db.CoverageLedger, limit int) []intentItem {
	if l == nil || limit <= 0 {
		return nil
	}
	rank := func(kind string) int {
		switch kind {
		case db.GapNeedsFollowUp:
			return 0
		case db.GapUnrecordedRiskClass:
			return 1
		default:
			return 2
		}
	}
	gaps := append([]db.CoverageGap(nil), l.Gaps...)
	if surfGaps := surfaceRiskGaps(l.Entries, coverageSurfacesFromEntries(l.Entries), limit*2); len(surfGaps) > 0 {
		gaps = append(gaps, surfGaps...)
	}
	sort.SliceStable(gaps, func(i, j int) bool { return rank(gaps[i].Kind) < rank(gaps[j].Kind) })
	pri := map[string]int{db.GapNeedsFollowUp: 8, db.GapUnrecordedRiskClass: 6}
	var out []intentItem
	for _, g := range gaps {
		if len(out) >= limit {
			break
		}
		var summary string
		switch g.Kind {
		case db.GapNeedsFollowUp:
			summary = fmt.Sprintf("Follow up open coverage gap: test %s on %s and record evidence (previous worker marked needs_follow_up)", g.RiskArea, g.Surface)
		case db.GapUnrecordedRiskClass:
			summary = fmt.Sprintf("Examine unrecorded mandatory risk class %s on in-scope surfaces and record coverage", g.RiskArea)
		case db.GapMissingEvidence:
			summary = fmt.Sprintf("Re-run %s on %s recording evidence (previous no_issue_found lacked evidence)", g.RiskArea, g.Surface)
		case db.GapMissingReason:
			summary = fmt.Sprintf("Re-examine %s on %s recording the ruled-out reason (previous entry lacked a reason)", g.RiskArea, g.Surface)
		default:
			continue
		}
		p := pri[g.Kind]
		if p == 0 {
			p = 5
		}
		out = append(out, intentItem{Summary: summary, Priority: p})
	}
	return out
}

// emitCoverageGapIntents dispatches up to limit gap intents for this task.
// Best-effort: churn/hypothesis rejections are skipped, not surfaced.
func (t *ToolSet) emitCoverageGapIntents(limit int) int {
	if t.coverageDisabled || t.as == nil || t.taskID <= 0 || t.ts == nil {
		return 0
	}
	l, err := t.as.CoverageLedger(t.taskID)
	if err != nil || l == nil {
		return 0
	}
	n := 0
	for _, it := range gapFollowUpIntents(l, limit) {
		if _, err := t.addOneIntent(it); err == nil {
			n++
		}
	}
	return n
}
