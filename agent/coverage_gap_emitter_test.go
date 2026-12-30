package agent

import (
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestGapFollowUpIntentsOrderingAndCap(t *testing.T) {
	l := &db.CoverageLedger{Gaps: []db.CoverageGap{
		{Kind: db.GapMissingEvidence, Surface: "/login", RiskArea: "sqli"},
		{Kind: db.GapUnrecordedRiskClass, RiskArea: "ssrf"},
		{Kind: db.GapNeedsFollowUp, Surface: "/upload", RiskArea: "rce"},
		{Kind: db.GapNeedsFollowUp, Surface: "/api/x", RiskArea: "idor"},
	}}
	out := gapFollowUpIntents(l, 3)
	if len(out) != 3 {
		t.Fatalf("want 3 intents (cap), got %d: %+v", len(out), out)
	}
	if !strings.Contains(out[0].Summary, "needs_follow_up") || !strings.Contains(out[0].Summary, "/upload") {
		t.Fatalf("first intent must be the needs_follow_up gap: %q", out[0].Summary)
	}
	if out[0].Priority != 8 {
		t.Fatalf("needs_follow_up priority = %d, want 8", out[0].Priority)
	}
	if !strings.Contains(out[2].Summary, "unrecorded mandatory risk class ssrf") {
		t.Fatalf("third intent must be unrecorded class: %q", out[2].Summary)
	}
	if got := gapFollowUpIntents(nil, 2); got != nil {
		t.Fatalf("nil ledger must yield nil, got %v", got)
	}
	if got := gapFollowUpIntents(l, 0); got != nil {
		t.Fatalf("limit 0 must yield nil, got %v", got)
	}
}

func TestEmitCoverageGapIntentsDisabledNoop(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetCoverageEnabled(false)
	if n := ts.emitCoverageGapIntents(2); n != 0 {
		t.Fatalf("disabled emitter dispatched %d intents, want 0", n)
	}
}
