package agent

import (
	"fmt"

	"github.com/syrex1013/ThreatX/db"
)

const defaultFrontierTarget = 4

// frontierTarget is how many ready intents the planner tries to keep queued.
func frontierTarget(workers int) int {
	if workers <= 0 {
		return defaultFrontierTarget
	}
	t := workers - 1
	if t < defaultFrontierTarget {
		return defaultFrontierTarget
	}
	return t
}

// plannerFreeLanes is ready-intent headroom under the frontier target.
func (t *ToolSet) plannerFreeLanes() int {
	if t.ts == nil {
		return 0
	}
	ready, err := t.ts.CountReadyIntents()
	if err != nil {
		return 0
	}
	target := t.frontierTarget()
	if ready >= target {
		return 0
	}
	return target - ready
}

func emitterCap(free, want int) int {
	if free <= 0 || want <= 0 {
		return 0
	}
	if want > free {
		return free
	}
	return want
}

// runMechanicalDispatch fills the frontier with deterministic intents when
// ready count is below the target. Returns total intents added.
func (t *ToolSet) runMechanicalDispatch(emit func(db.Activity)) int {
	if t.ts == nil {
		return 0
	}
	free := t.plannerFreeLanes()
	if free <= 0 {
		return 0
	}
	total := 0
	if n := t.emitHypothesisIntents(emitterCap(free, 4)); n > 0 {
		total += n
		free -= n
		if emit != nil {
			emit(db.Activity{Kind: "text", Worker: "planner", Summary: fmt.Sprintf("hypothesis emitter: dispatched %d intent(s) from open hypotheses", n)})
		}
	}
	if n := t.emitInvariantIntents(emitterCap(free, 2)); n > 0 {
		total += n
		free -= n
		if emit != nil {
			emit(db.Activity{Kind: "text", Worker: "planner", Summary: fmt.Sprintf("invariant emitter: dispatched %d invariant/violation intent(s)", n)})
		}
	}
	if n := t.emitChainSynthesisIntents(emitterCap(free, 2)); n > 0 {
		total += n
		free -= n
		if emit != nil {
			emit(db.Activity{Kind: "text", Worker: "planner", Summary: fmt.Sprintf("chain synthesizer: dispatched %d chain-synthesis intent(s)", n)})
		}
	}
	if n := t.emitCoverageGapIntents(emitterCap(free, 6)); n > 0 {
		total += n
		free -= n
		if emit != nil {
			emit(db.Activity{Kind: "text", Worker: "planner", Summary: fmt.Sprintf("coverage gap emitter: dispatched %d follow-up intent(s) from ledger gaps", n)})
		}
	}
	if n := t.emitChainReviewIntents(emitterCap(free, 2)); n > 0 {
		total += n
		free -= n
		if emit != nil {
			emit(db.Activity{Kind: "text", Worker: "planner", Summary: fmt.Sprintf("chain emitter: dispatched %d chain-review intent(s)", n)})
		}
	}
	if n := t.emitChainIntents(emitterCap(free, 2)); n > 0 {
		total += n
		free -= n
		if emit != nil {
			emit(db.Activity{Kind: "text", Worker: "planner", Summary: fmt.Sprintf("chain emitter: dispatched %d capability-chain intent(s)", n)})
		}
	}
	if n := t.emitResumeIntents(emitterCap(free, 2)); n > 0 {
		total += n
		if emit != nil {
			emit(db.Activity{Kind: "text", Worker: "planner", Summary: fmt.Sprintf("resume emitter: dispatched %d resume intent(s) from exhausted intents", n)})
		}
	}
	return total
}
