package agent

import (
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestHoneypotPreflightBlock(t *testing.T) {
	none := honeypotPreflightBlock([]*db.Asset{{ID: 1, Domain: "app.example.com", Extra: map[string]any{"waf_vendors": []string{"cloudflare"}}}})
	if none != "" {
		t.Fatalf("unexpected block for clean asset: %q", none)
	}
	flagged := &db.Asset{
		ID: 2, Domain: "decoy.example.com",
		Extra: map[string]any{"honeypot": map[string]any{
			"detected": true, "confidence": "high", "vendors": []string{"cowrie"},
			"evidence": []string{"banner:ssh-2.0-openssh_6.0p1 debian-4+deb7u2"},
		}},
	}
	got := honeypotPreflightBlock([]*db.Asset{flagged})
	if got == "" {
		t.Fatal("expected honeypot warning")
	}
	for _, want := range []string{"PRE-WORKER HONEYPOT GATE", "decoy.example.com", "cowrie", "high"} {
		if !strings.Contains(got, want) {
			t.Errorf("warning missing %q: %s", want, got)
		}
	}
}
