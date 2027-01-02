package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestChainSynthesisIntents(t *testing.T) {
	mkFinding := func(id int64, summary, sev string) *db.Node {
		raw, _ := json.Marshal(map[string]any{"summary": summary, "severity": sev})
		return &db.Node{ID: id, Kind: db.KindFinding, Payload: raw}
	}
	findings := []*db.Node{
		mkFinding(10, "Open redirect on /login?next=", "low"),
		mkFinding(11, "OAuth token leaked via Referer", "low"),
		mkFinding(12, "Critical RCE on /admin", "critical"),
	}
	out := chainSynthesisIntents(nil, findings, 4)
	if len(out) == 0 {
		t.Fatalf("expected a chain synthesis intent")
	}
	first := out[0]
	if !strings.Contains(first.Summary, "Chain synthesis") || !strings.Contains(first.Summary, "open_redirect") {
		t.Fatalf("unexpected summary: %q", first.Summary)
	}
	if len(first.ParentIDs) != 2 {
		t.Fatalf("want two parent ids, got %d", len(first.ParentIDs))
	}
	if first.Priority != 7 {
		t.Fatalf("priority = %d, want 7", first.Priority)
	}
}

func TestChainSynthesisSkipsHighSeverityFindings(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{"summary": "Open redirect on /login", "severity": "high"})
	out := chainSynthesisIntents(nil, []*db.Node{{ID: 1, Kind: db.KindFinding, Payload: raw}}, 4)
	if len(out) != 0 {
		t.Fatalf("high severity findings should not be treated as low-signal chain inputs: %+v", out)
	}
}
