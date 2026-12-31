package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/memory"
)

const (
	plannerRecallHits = 12
	workerRecallHits  = 8
	plannerRecallMaxB = 4096
	workerRecallMaxB  = 3072
)

// relevantMemoryForPlanner builds ranked recall for the planner round.
func (t *ToolSet) relevantMemoryForPlanner(ctx context.Context, overview map[string]any, env dataEnvelope) string {
	if t.ts == nil || t.ts.DB() == nil {
		return ""
	}
	q := plannerRecallQuery(overview)
	if q == "" {
		return ""
	}
	hits, lat, err := hybridRecall(ctx, t.ts, q, plannerRecallHits, false)
	if err != nil {
		log.Printf("[recall] planner query failed: %v", err)
		return ""
	}
	hits = excludeRecentFactHits(hits, overview)
	body := renderRecallHits(hits, plannerRecallMaxB)
	if body == "" {
		return ""
	}
	log.Printf("[recall] planner hits=%d latency=%s query=%q", len(hits), lat, truncOutput(q, 80))
	return env.wrap("relevant_memory", body)
}

func (t *ToolSet) relevantMemoryForWorker(ctx context.Context, intentSummary string, hosts []string, overview map[string]any, env dataEnvelope) string {
	if t.ts == nil || t.ts.DB() == nil {
		return ""
	}
	q := workerRecallQuery(intentSummary, hosts)
	if q == "" {
		return ""
	}
	hits, lat, err := hybridRecall(ctx, t.ts, q, workerRecallHits, false)
	if err != nil {
		log.Printf("[recall] worker query failed: %v", err)
		return ""
	}
	hits = excludeRecentFactHits(hits, overview)
	body := renderRecallHits(hits, workerRecallMaxB)
	if body == "" {
		return ""
	}
	log.Printf("[recall] worker hits=%d latency=%s", len(hits), lat)
	return env.wrap("relevant_memory", body)
}

func hybridRecall(ctx context.Context, ts *db.ExplorationStore, query string, limit int, memoryOnly bool) ([]memory.Hit, time.Duration, error) {
	start := time.Now()
	mem := memory.New(ts.DB()).Scope(ts.ID())
	// Cross-task: memories scoped to this task's company are recalled too, so a
	// confirmed dead end / bypass from an earlier task on the same estate is
	// visible here instead of being re-derived.
	companies, _ := ts.DB().TaskCompaniesForExploration(ctx, ts.ID())
	hits, err := mem.Recall(ctx, memory.RecallQuery{Text: query, Limit: limit, MemoryOnly: memoryOnly, CompanyIDs: companies})
	return hits, time.Since(start), err
}

func plannerRecallQuery(overview map[string]any) string {
	var parts []string
	if task, ok := overview["task"].(map[string]any); ok {
		if g, _ := task["goal"].(string); strings.TrimSpace(g) != "" {
			parts = append(parts, g)
		}
	}
	if hyps, ok := overview["open_hypotheses"].([]map[string]any); ok {
		for i, h := range hyps {
			if i >= 3 {
				break
			}
			if txt, _ := h["hypothesis"].(string); txt != "" {
				parts = append(parts, txt)
			}
		}
	}
	if gaps, ok := overview["coverage_gaps_top"].([]string); ok {
		parts = append(parts, gaps...)
	}
	return truncOutput(strings.Join(parts, " "), 400)
}

func workerRecallQuery(summary string, hosts []string) string {
	parts := []string{strings.TrimSpace(summary)}
	parts = append(parts, hosts...)
	return truncOutput(strings.Join(parts, " "), 300)
}

func excludeRecentFactHits(hits []memory.Hit, overview map[string]any) []memory.Hit {
	recent := map[int64]bool{}
	if facts, ok := overview["recent_facts"].([]map[string]any); ok {
		for _, f := range facts {
			if id := int64FromAny(f["id"]); id > 0 {
				recent[id] = true
			}
		}
	}
	out := make([]memory.Hit, 0, len(hits))
	for _, h := range hits {
		if h.Source == memory.SourceNode && recent[h.ID] {
			continue
		}
		out = append(out, h)
	}
	return out
}

func renderRecallHits(hits []memory.Hit, maxBytes int) string {
	if len(hits) == 0 {
		return ""
	}
	var b strings.Builder
	for _, h := range hits {
		line := fmt.Sprintf("- [%s/%s #%d score=%.3f] %s\n", h.Source, h.Kind, h.ID, h.Score, truncOutput(h.Snippet, 220))
		if b.Len()+len(line) > maxBytes {
			break
		}
		b.WriteString(line)
	}
	return strings.TrimSpace(b.String())
}

func coverageGapLabels(l *db.CoverageLedger, n int) []string {
	if l == nil || n <= 0 {
		return nil
	}
	out := make([]string, 0, n)
	for i, g := range l.Gaps {
		if i >= n {
			break
		}
		out = append(out, g.String())
	}
	return out
}

// attachCoveragePlannerBlocks adds matrix/gap hints into overview during planning.
func (t *ToolSet) attachCoveragePlannerBlocks(out map[string]any) {
	if t.coverageDisabled || t.as == nil || t.taskID <= 0 {
		return
	}
	l, err := t.as.CoverageLedger(t.taskID)
	if err != nil || l == nil {
		return
	}
	surfaces := coverageSurfacesFromEntries(l.Entries)
	if t.as.DB() != nil {
		if routes, err := t.as.DB().ListRouteCatalog(t.taskID, 40); err == nil {
			for _, r := range routes {
				surfaces = append(surfaces, r.URL)
			}
		}
	}
	out["coverage_matrix"] = coverageMatrix(l.Entries, surfaces)
	out["coverage_gaps_top"] = coverageGapLabels(l, 5)
	if extra := surfaceRiskGaps(l.Entries, surfaces, 8); len(extra) > 0 {
		out["coverage_surface_class_gaps"] = extra
	}
}

func coverageSurfacesFromEntries(entries []db.CoverageEntry) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		s := strings.TrimSpace(e.Surface)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// snapshotOverviewJSON helps tests assert recall framing without a full round.
func snapshotOverviewJSON(overview map[string]any) string {
	b, _ := json.Marshal(overview)
	return string(b)
}
