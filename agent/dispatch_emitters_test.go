package agent

import (
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/memory"
)

func TestFrontierTargetAndFreeLanes(t *testing.T) {
	if got := frontierTarget(0); got != 4 {
		t.Fatalf("frontierTarget(0)=%d want 4", got)
	}
	if got := frontierTarget(3); got != 4 {
		t.Fatalf("frontierTarget(3)=%d want 4", got)
	}
	if got := frontierTarget(8); got != 7 {
		t.Fatalf("frontierTarget(8)=%d want 7", got)
	}
	ts := NewToolSet(nil, "planner")
	ts.SetTaskWorkers(5)
	if ts.frontierTarget() != 4 {
		t.Fatalf("toolset frontier target=%d want 4", ts.frontierTarget())
	}
}

func TestEmitterCap(t *testing.T) {
	if emitterCap(0, 3) != 0 || emitterCap(2, 5) != 2 || emitterCap(4, 1) != 1 {
		t.Fatalf("emitterCap broken")
	}
}

func TestRenderRecallHitsCap(t *testing.T) {
	hits := make([]memory.Hit, 0, 20)
	for i := 0; i < 20; i++ {
		hits = append(hits, memory.Hit{Source: "memory", Kind: "semantic", ID: int64(i), Snippet: strings.Repeat("x", 200)})
	}
	body := renderRecallHits(hits, 500)
	if len(body) > 600 {
		t.Fatalf("recall body too long: %d", len(body))
	}
}
