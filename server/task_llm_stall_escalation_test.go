package server

import (
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

func TestReasoningRankOrdersStrongerProfiles(t *testing.T) {
	base := reasoningRank(&db.LLMProfile{})
	low := reasoningRank(&db.LLMProfile{ReasoningEffort: "low"})
	medium := reasoningRank(&db.LLMProfile{ReasoningEffort: "medium"})
	high := reasoningRank(&db.LLMProfile{ReasoningEffort: "high"})
	xhigh := reasoningRank(&db.LLMProfile{ReasoningEffort: "xhigh"})
	maxRank := reasoningRank(&db.LLMProfile{ReasoningEffort: "max"})
	thinking := reasoningRank(&db.LLMProfile{ThinkingType: "enabled"})
	if !(base < low && low < medium && medium < high && high < xhigh && xhigh < maxRank) {
		t.Fatalf("reasoning effort rank not monotonic: %d %d %d %d %d %d", base, low, medium, high, xhigh, maxRank)
	}
	if thinking <= base {
		t.Fatalf("thinking-enabled profile should outrank base: %d vs %d", thinking, base)
	}
}

func TestFastCTFShortensWaitsOnlyWhenEnabled(t *testing.T) {
	def := 120 * time.Second
	standard := db.TaskExecutionMode{}
	if got := targetWaitFor(standard, def); got != def {
		t.Fatalf("standard wait = %v, want %v", got, def)
	}
	fast := db.TaskExecutionMode{Mode: db.TaskModeFastCTF}
	if !fastCTF(fast) {
		t.Fatal("fast_ctf mode not detected")
	}
	got := targetWaitFor(fast, def)
	if got <= 0 || got >= def {
		t.Fatalf("fast_ctf wait = %v, want positive and shorter than %v", got, def)
	}
	if fast.Options.SkipDecomposition() {
		t.Fatal("fast_ctf alone must not force skip_goal_decomposition")
	}
}
