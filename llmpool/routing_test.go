package llmpool

import (
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestOrderSpillsAwayFromOverloadedHead(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetRoutingPolicy(2, 0)
	head := member(1, "head", RankActive, okProv("head", "H"))
	next := member(2, "next", 5, okProv("next", "N"))
	p := New([]*Member{head, next}, reg)

	end1 := reg.BeginCall(head.ID)
	end2 := reg.BeginCall(head.ID)
	defer end1()
	defer end2()

	order := p.order(llm.CompletionRequest{})
	if len(order) < 2 || order[0].ID != next.ID {
		t.Fatalf("overloaded head must spill to next member, got %#v", order)
	}
}

func TestOrderSkipsRateLimitedMember(t *testing.T) {
	reg := NewRegistry(nil, nil)
	head := member(1, "head", RankActive, okProv("head", "H"))
	head.RatePerMinute = 1
	next := member(2, "next", 5, okProv("next", "N"))
	p := New([]*Member{head, next}, reg)

	end := reg.BeginCall(head.ID)
	defer end()

	order := p.order(llm.CompletionRequest{})
	if len(order) != 1 || order[0].ID != next.ID {
		t.Fatalf("rate-limited head must be skipped while another member has budget, got %#v", order)
	}
}

func TestOrderSpillsOnDegradedLatency(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetRoutingPolicy(100, 10*time.Millisecond)
	head := member(1, "head", RankActive, okProv("head", "H"))
	next := member(2, "next", 5, okProv("next", "N"))
	p := New([]*Member{head, next}, reg)

	end := reg.BeginCall(head.ID)
	time.Sleep(20 * time.Millisecond)
	end()

	order := p.order(llm.CompletionRequest{})
	if len(order) < 2 || order[0].ID != next.ID {
		t.Fatalf("slow head must spill to next member, got %#v", order)
	}
}

func TestBeginCallTracksInflightAndLatency(t *testing.T) {
	reg := NewRegistry(nil, nil)
	end := reg.BeginCall(7)
	load := reg.Load(7, 0)
	if load.InFlight != 1 {
		t.Fatalf("in-flight = %d, want 1", load.InFlight)
	}
	end()
	load = reg.Load(7, 0)
	if load.InFlight != 0 || load.EWMA <= 0 {
		t.Fatalf("after completion load = %#v, want inflight 0 and positive EWMA", load)
	}
}
