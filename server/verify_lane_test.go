package server

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestSpeculativeVerifyLaneRunsAndDedupes(t *testing.T) {
	lane := newSpeculativeVerifyLane(1, 8)
	var runs atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	if !lane.Submit(1, func() {
		runs.Add(1)
		close(started)
		<-release
	}) {
		t.Fatalf("first submit rejected")
	}
	<-started
	if lane.Submit(1, func() { runs.Add(1) }) {
		t.Fatalf("duplicate submit for same finding should be coalesced")
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for runs.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if runs.Load() != 1 {
		t.Fatalf("runs = %d, want 1", runs.Load())
	}
}
