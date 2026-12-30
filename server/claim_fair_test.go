package server

import "testing"

func TestShouldYieldClaimLeastRunningFirst(t *testing.T) {
	self := claimLoad{ID: "1", Running: 3, Ready: 2}
	others := []claimLoad{
		{ID: "1", Running: 3, Ready: 2},
		{ID: "2", Running: 1, Ready: 4},
		{ID: "3", Running: 0, Ready: 0},
	}
	if !shouldYieldClaim(self, others) {
		t.Fatal("busier task must yield while a lighter task still has ready intents")
	}
	if shouldYieldClaim(claimLoad{ID: "2", Running: 1, Ready: 4}, others) {
		t.Fatal("least-running task with ready work must not yield")
	}
	if shouldYieldClaim(self, []claimLoad{{ID: "3", Running: 0, Ready: 0}}) {
		t.Fatal("idle task with no ready work must not steal the claim")
	}
}
