package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/memory"
)

// IntentHarvestInput describes one settled worker intent for automatic memory harvest.
type IntentHarvestInput struct {
	TaskID        int64
	ExplorationID int64
	IntentID      int64
	WorkerName    string
	IntentSummary string
	State         string
	Wrote         WriteCounts
}

var harvestProbeTools = map[string]bool{
	"Bash": true, "dir_probe": true, "nuclei_scan": true, "waf_bypass": true, "race_http": true,
	"ssrf_probe": true, "http_request": true, "sql_probe": true, "raw_http": true, "waf_differential": true,
}

// HarvestIntentMemory records dead ends and tested surfaces when the model skipped memory tools.
func HarvestIntentMemory(ctx context.Context, ts *db.ExplorationStore, as *db.AssetStore, pg *db.DB, in IntentHarvestInput) {
	if ts == nil || as == nil || in.IntentID <= 0 || in.TaskID <= 0 {
		return
	}
	switch in.State {
	case "done", "exhausted":
	default:
		if in.State != "blocked" {
			return
		}
	}
	if in.Wrote.Findings > 0 {
		return
	}
	trace, err := ts.ActivityTrace(in.IntentID, 400)
	if err != nil || len(trace) == 0 {
		if in.State == "blocked" && in.Wrote.Total() == 0 {
			return
		}
	}
	if in.State == "blocked" && in.Wrote.Total() == 0 && !intentTraceHasProbe(trace) {
		return
	}
	if intentTraceUsedTool(trace, "failed_angles") {
		return
	}
	host := intentHarvestPrimaryHost(in.IntentSummary, trace)
	summary := intentHarvestOutcomeSummary(trace, in.IntentSummary, in.State)
	if summary == "" {
		summary = fmt.Sprintf("intent #%d settled %s with no findings", in.IntentID, in.State)
	}
	_, _ = as.AddFailedAngle(in.TaskID, in.WorkerName, host, in.IntentSummary, summary)
	if pg != nil {
		mem := memory.New(pg).Scope(in.ExplorationID)
		entry := memory.Entry{
			Kind:     memory.KindSemantic,
			Category: "dead_end",
			Title:    clipSkillDesc(in.IntentSummary),
			Content:  summary,
		}
		if _, _, err := mem.Remember(ctx, entry); err == nil {
			rememberCompanySemantic(ctx, pg, in.ExplorationID, entry)
		}
	}
	if pg != nil {
		for _, h := range intentHarvestDeadHosts(trace) {
			_ = pg.MarkDeadHost(in.TaskID, h.host, h.reason, time.Now().Add(24*time.Hour))
		}
	}
}

type deadHostHint struct {
	host, reason string
}

func intentTraceUsedTool(trace []db.Activity, tool string) bool {
	for _, a := range trace {
		if a.Kind == "tool_use" && a.Tool == tool {
			return true
		}
	}
	return false
}

func intentTraceHasProbe(trace []db.Activity) bool {
	for _, a := range trace {
		if a.Kind == "tool_use" && harvestProbeTools[a.Tool] {
			return true
		}
	}
	return false
}

func intentHarvestPrimaryHost(summary string, trace []db.Activity) string {
	for h := range intentChurnExtractHosts(normalizeIntentChurnSummary(summary)) {
		return h
	}
	for _, a := range trace {
		for h := range intentChurnExtractHosts(strings.ToLower(a.Summary)) {
			return h
		}
	}
	return ""
}

func intentHarvestOutcomeSummary(trace []db.Activity, intentSummary, state string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "auto-harvest (%s, findings=0): ", state)
	n := 0
	for _, a := range trace {
		if a.Kind != "tool_use" && a.Kind != "tool_result" {
			continue
		}
		if a.Tool != "" && !harvestProbeTools[a.Tool] && a.Kind == "tool_use" {
			continue
		}
		line := strings.TrimSpace(a.Summary)
		if line == "" {
			continue
		}
		if a.IsError {
			line += " (error)"
		}
		fmt.Fprintf(&b, "[%s %s] %s; ", a.Kind, a.Tool, clipSkillDesc(line))
		n++
		if n >= 20 {
			break
		}
	}
	if n == 0 {
		return clipSkillDesc(intentSummary)
	}
	return strings.TrimSpace(b.String())
}

func intentHarvestDeadHosts(trace []db.Activity) []deadHostHint {
	var out []deadHostHint
	seen := map[string]bool{}
	for _, a := range trace {
		text := strings.ToLower(a.Summary)
		if text == "" {
			continue
		}
		reason := ""
		switch {
		case strings.Contains(text, "nxdomain"):
			reason = "nxdomain"
		case strings.Contains(text, "error code: 1016"), strings.Contains(text, "1016"):
			reason = "cloudflare_1016"
		case strings.Contains(text, "cloudflare") && strings.Contains(text, "530"):
			reason = "cloudflare_530"
		default:
			continue
		}
		for h := range intentChurnExtractHosts(text) {
			if seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, deadHostHint{host: h, reason: reason})
		}
	}
	return out
}
