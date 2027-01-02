package agent

import (
	"strings"
	"testing"
)

func TestDetectFlowInvariantsAndViolations(t *testing.T) {
	flows := detectFlowInvariants([]string{
		"https://app.example/checkout/pay",
		"POST /oauth/authorize?redirect_uri=",
		"unrelated static page",
	})
	if len(flows) != 2 {
		t.Fatalf("want 2 flows, got %d: %+v", len(flows), flows)
	}
	byName := map[string]flowSpec{}
	for _, f := range flows {
		byName[f.Name] = f
		if len(f.Invariants) == 0 || f.Surface == "" {
			t.Fatalf("flow missing invariants/surface: %+v", f)
		}
	}
	if _, ok := byName["checkout"]; !ok {
		t.Fatalf("checkout flow not detected: %+v", flows)
	}
	if _, ok := byName["oauth"]; !ok {
		t.Fatalf("oauth flow not detected: %+v", flows)
	}
	violations := flowViolationIntents(byName["checkout"], 2)
	if len(violations) != 2 {
		t.Fatalf("want 2 violation intents, got %d", len(violations))
	}
	if !strings.Contains(violations[0].Summary, "step-skipping") || !strings.Contains(violations[1].Summary, "replay") {
		t.Fatalf("unexpected violations: %+v", violations)
	}
	if violations[0].Priority != 7 {
		t.Fatalf("violation priority = %d, want 7", violations[0].Priority)
	}
}
