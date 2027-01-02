package agent

import (
	"strings"
	"testing"
)

func TestDeltaFromObservations(t *testing.T) {
	got := DeltaFromObservations(
		ResponseObs{Status: 200, Size: 1000, LatencyMs: 120, JSONKeys: 2},
		ResponseObs{Status: 200, Size: 2800, LatencyMs: 600, JSONKeys: 6},
	)
	for _, want := range []string{"size +1800B", "json_keys +4", "latency +480ms"} {
		if !strings.Contains(got, want) {
			t.Fatalf("delta %q missing %q", got, want)
		}
	}
	if got := DeltaFromObservations(ResponseObs{Status: 200, Size: 10}, ResponseObs{Status: 200, Size: 10}); got != "no material delta" {
		t.Fatalf("identical observations delta = %q", got)
	}
}
