package server

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Autumn-27/norma/harness"
	"github.com/syrex1013/ThreatX/agent"
)

func TestStalledSessionReason(t *testing.T) {
	wroteNothing := agent.WriteCounts{}
	wroteFact := agent.WriteCounts{Facts: 1}
	cases := []struct {
		name      string
		reason    harness.TerminalReason
		err       error
		final     string
		wrote     agent.WriteCounts
		wantReset bool
	}{
		{"noa budget", harness.ReasonModelError, fmt.Errorf("worker: %w", agent.ErrNoaBudget), "", wroteNothing, true},
		{"idle completion with no writes", harness.ReasonCompleted, nil, "", wroteNothing, true},
		{"idle completion that wrote a fact", harness.ReasonCompleted, nil, "", wroteFact, false},
		{"completion with final text", harness.ReasonCompleted, nil, "done", wroteNothing, false},
		{"ordinary model error", harness.ReasonModelError, errors.New("boom"), "", wroteNothing, false},
		{"max turns", harness.ReasonMaxTurns, nil, "", wroteNothing, false},
	}
	for _, tc := range cases {
		got := stalledSessionReason(tc.reason, tc.err, tc.final, "end_turn", tc.wrote) != ""
		if got != tc.wantReset {
			t.Errorf("%s: reset=%v, want %v", tc.name, got, tc.wantReset)
		}
	}
}
