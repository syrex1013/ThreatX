package server

import "testing"

func TestStarvationMinOpenThreshold(t *testing.T) {
	workers := 4
	running := 2
	open := 1
	minOpen := 1
	if spare := workers - running; spare > minOpen {
		minOpen = spare
	}
	if minOpen != 2 {
		t.Fatalf("minOpen=%d want 2", minOpen)
	}
	shouldWake := open < minOpen && running > 0 && running < workers
	if !shouldWake {
		t.Fatal("expected starvation wake")
	}
	open = 2
	shouldWake = open < minOpen && running > 0 && running < workers
	if shouldWake {
		t.Fatal("expected no wake when open meets spare headroom")
	}
}
