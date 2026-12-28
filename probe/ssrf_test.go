package probe

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestSSRFProbeBoundedAndConcurrent(t *testing.T) {
	if got := len(SSRFTargets()); got != 16 {
		t.Fatalf("want 16 SSRF targets, got %d", got)
	}
	// Blackhole TEST-NET address: without the per-target timeout this would
	// block for the full client timeout (default: no timeout).
	client := &http.Client{}
	start := time.Now()
	res := SSRFProbe(context.Background(), client, []SSRFProbeTarget{
		{Label: "a", URL: "http://192.0.2.1/"},
		{Label: "b", URL: "http://192.0.2.2/"},
	})
	elapsed := time.Since(start)
	if len(res) != 2 || res[0].Label != "a" || res[1].Label != "b" {
		t.Fatalf("order not deterministic: %+v", res)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("SSRF probe took too long: %s", elapsed)
	}
}
