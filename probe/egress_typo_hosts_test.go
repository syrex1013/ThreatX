package probe

import "testing"

func TestKnownBadProbeHost(t *testing.T) {
	if _, ok := KnownBadProbeHost("birmart.com"); !ok {
		t.Fatal("expected typo host")
	}
	if _, ok := KnownBadProbeHost("api.bitmart.com"); ok {
		t.Fatal("valid host should not match")
	}
}