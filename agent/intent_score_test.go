package agent

import (
	"encoding/json"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestScoreIntentEVAndPriority(t *testing.T) {
	high := scoreIntentEV("Exploit SQLi auth bypass to RCE on api.example.com", 1.0, 1.0, 1200)
	low := scoreIntentEV("Map additional static assets on www.example.com", 1.0, 1.0, 5000)
	if high <= low {
		t.Fatalf("high severity should outrank low severity: high=%v low=%v", high, low)
	}
	hp := intentEVPriority(high)
	if hp < 1 || hp > 10 {
		t.Fatalf("ev priority out of range: %d", hp)
	}
	if combineIntentPriority(0, hp) != hp {
		t.Fatalf("zero planner priority must use EV priority")
	}
	if got := combineIntentPriority(10, 2); got != 6 {
		t.Fatalf("blend = %d, want 6", got)
	}
}

func TestIntentDecayFromDeadEnds(t *testing.T) {
	dead := []db.FailedAngle{
		{Host: "api.example.com", Angle: "test idor on /api/orders", Reason: "403 blocked by cloudflare"},
		{Host: "api.example.com", Angle: "test idor again", Reason: "identical 403 response"},
	}
	decay := intentDecayFromHistory("Test IDOR on api.example.com /api/orders", dead, nil, nil)
	if decay < 2 {
		t.Fatalf("decay = %d, want >= 2", decay)
	}
	it := intentItem{Summary: "Test IDOR on api.example.com /api/orders", Priority: 9}
	_, pri := applyIntentScore(&it, nil, dead, nil)
	if pri >= 9 {
		t.Fatalf("dead-end history must lower priority, got %d", pri)
	}
}

func TestIntentSurfaceNovelty(t *testing.T) {
	prior := []*db.Node{}
	for i := 0; i < 3; i++ {
		raw, _ := json.Marshal(map[string]any{"summary": "probe api.example.com endpoint"})
		prior = append(prior, &db.Node{Kind: db.KindIntent, Payload: raw})
	}
	novel := intentSurfaceNovelty("probe api.example.com endpoint", prior)
	fresh := intentSurfaceNovelty("probe new.example.org endpoint", prior)
	if fresh <= novel {
		t.Fatalf("fresh host should be more novel: fresh=%v novel=%v", fresh, novel)
	}
}

func TestApplyIntentScorePayloadFactors(t *testing.T) {
	it := intentItem{Summary: "Exploit SSRF to cloud metadata on api.example.com", Priority: 6}
	f, pri := applyIntentScore(&it, nil, nil, nil)
	if f.PotentialSeverity < 3 || f.EstimatedTokens <= 0 || f.EV <= 0 || f.EVPriority < 1 {
		t.Fatalf("invalid factors: %+v", f)
	}
	if pri < 1 || pri > 10 {
		t.Fatalf("priority out of range: %d", pri)
	}
}
