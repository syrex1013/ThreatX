package server

import (
	"fmt"
	"testing"
)

// The reproduced-verdict retest upgrade is gated by the shared proof
// differential: bound proof traffic identical to its benign baseline cannot
// upgrade a finding, while a controlled difference can.
func TestRetestPredicateAllowsUpgrade(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	if s.retestPredicateAllowsUpgrade(f.FindingID) {
		t.Fatal("proof without a baseline must not allow a reproduced upgrade")
	}
	seedServerEvidenceFlow(t, s, "b", []byte(verificationBody))
	w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), `{"traffic_refs":[{"traffic_id":"b","role":"baseline"}]}`)
	if w.Code != 200 {
		t.Fatalf("bind baseline: %d %s", w.Code, w.Body)
	}
	if s.retestPredicateAllowsUpgrade(f.FindingID) {
		t.Fatal("proof identical to baseline must not allow a reproduced upgrade")
	}

	s2, f2, req2 := verificationFixture(t, "proof")
	seedServerEvidenceFlow(t, s2, "b", []byte("HTTP/1.1 200 OK\nlogin form, no dump"))
	w = req2("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f2.FindingID), `{"traffic_refs":[{"traffic_id":"b","role":"baseline"}]}`)
	if w.Code != 200 {
		t.Fatalf("bind baseline: %d %s", w.Code, w.Body)
	}
	if !s2.retestPredicateAllowsUpgrade(f2.FindingID) {
		t.Fatal("controlled difference should allow a reproduced upgrade")
	}
}
