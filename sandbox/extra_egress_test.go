package sandbox

import (
	"os"
	"testing"
)

func TestExtraEgressDomains(t *testing.T) {
	t.Setenv("THREATX_SANDBOX_EGRESS_EXTRA_DOMAINS", " eth.llamarpc.com,cloudflare-eth.com ")
	got := ExtraEgressDomains()
	if len(got) != 2 || got[0] != "eth.llamarpc.com" || got[1] != "cloudflare-eth.com" {
		t.Fatalf("got %v", got)
	}
	t.Setenv("THREATX_SANDBOX_EGRESS_EXTRA_DOMAINS", "")
	if len(ExtraEgressDomains()) != 0 {
		t.Fatalf("expected empty")
	}
	_ = os.Unsetenv("THREATX_SANDBOX_EGRESS_EXTRA_DOMAINS")
}
