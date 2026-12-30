package agent

import (
	"encoding/json"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestIngestA2AArtifactsCapabilitiesAndFacts(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "worker")

	data, _ := json.Marshal(map[string]any{
		"capabilities": []map[string]any{
			{"holder": "peer_session", "verb": "read_orders", "object": "tenant-db", "evidence": "SELECT returned rows", "status": "held"},
			{"holder": "peer_session", "verb": "frobnicate_stuff", "object": "x", "evidence": "bogus verb must be skipped"},
			{"holder": "peer_session", "verb": "execute_query", "object": "tenant-db", "evidence": "need shell", "status": "required"},
		},
		"findings": []map[string]any{
			{"vulnclass": "sqli", "name": "SQLi in search", "severity": "high", "summary": "UNION SELECT returned admin hash"},
		},
	})
	caps, facts := tsx.ingestA2AArtifacts([]A2AArtifact{{Name: "result", Data: data}})
	if caps != 2 || facts != 1 {
		t.Fatalf("ingested caps=%d facts=%d, want 2/1 (invalid verb skipped)", caps, facts)
	}
	held, required, _ := tsx.capabilityOverview()
	if len(held) != 1 || held[0]["verb"] != "read_orders" || held[0]["verified"] != false {
		t.Fatalf("held = %+v, want one unverified read_orders", held)
	}
	if len(required) != 1 || required[0]["verb"] != "execute_query" {
		t.Fatalf("required = %+v, want execute_query", required)
	}
	// Peer finding must be an inferred a2a fact, never a finding node.
	found := false
	nodes, err := ts.ListByKind(db.KindFact, 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		if p["source"] == "a2a" && p["vulnclass"] == "sqli" && p["confidence"] == "inferred" {
			found = true
		}
	}
	if !found {
		t.Fatal("peer finding fact (source=a2a, inferred) not stored")
	}
	if findings, _ := ts.ListByKind(db.KindFinding, 100); len(findings) != 0 {
		t.Fatalf("peer findings must not become finding nodes, got %d", len(findings))
	}
	// Bare-array artifact form.
	bare, _ := json.Marshal([]map[string]any{{"holder": "peer", "verb": "access_api", "object": "internal"}})
	caps, _ = tsx.ingestA2AArtifacts([]A2AArtifact{{Data: bare}})
	if caps != 1 {
		t.Fatalf("bare array ingest caps=%d, want 1", caps)
	}
}

func TestIngestA2AArtifactsNoStoreNoop(t *testing.T) {
	tsx := NewToolSet(nil, "worker")
	caps, facts := tsx.ingestA2AArtifacts([]A2AArtifact{{Data: json.RawMessage(`{"capabilities":[{"holder":"a","verb":"read_x","object":"y"}]}`)}})
	if caps != 0 || facts != 0 {
		t.Fatalf("no-store ingest = %d/%d, want 0/0", caps, facts)
	}
}
