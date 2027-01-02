package server

import (
	"context"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

func seedLiveExchange(t *testing.T, s *Server, id, host, url string, ts int64) {
	t.Helper()
	if _, err := s.m.traffic.DB().Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,'GET','/x',?,200,'text/plain',0,10,'')`, id, ts, host, url); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.traffic.DB().Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET /x HTTP/1.1','HTTP/1.1 200 OK',?,?)`, id, []byte{}, []byte("proof-body")); err != nil {
		t.Fatal(err)
	}
}

func TestEvidenceRecordAutoLinksCapturedTraffic(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	stored, err := pg.GetFinding(f.FindingID)
	if err != nil || stored == nil || stored.TaskID == nil {
		t.Fatalf("fixture finding: %v %+v", err, stored)
	}
	taskID := *stored.TaskID
	var expID int64
	if err := pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	const targetURL = "https://auto.example.test/api/v1/items/42?x=1"
	seedLiveExchange(t, s, "auto-proof", "auto.example.test", targetURL, now)
	seedLiveExchange(t, s, "auto-other", "auto.example.test", "https://auto.example.test/api/other", now-1)

	out, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID: taskID, ExplorationID: expID, Worker: "test", VulnClass: "IDOR", Name: "Auto-link",
		Severity: "medium", Summary: "GET " + targetURL + " leaks another user's record",
		Evidence: "curl '" + targetURL + "' -> 200 proof-body", AssetIDs: nil,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Traffic.Bindings) != 1 {
		t.Fatalf("auto-linked bindings = %d, want 1: %+v", len(out.Traffic.Bindings), out.Traffic)
	}
	b := out.Traffic.Bindings[0]
	if b.Snapshot.SourceTrafficID != "auto-proof" || b.Role != "proof" {
		t.Fatalf("binding = %+v", b)
	}
}

func TestAutoLinkUnboundFindingsBackfillsExistingFinding(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	stored, err := pg.GetFinding(f.FindingID)
	if err != nil || stored == nil || stored.TaskID == nil {
		t.Fatalf("fixture finding: %v %+v", err, stored)
	}
	taskID := *stored.TaskID
	var expID int64
	if err := pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	const targetURL = "https://backfill.example.test/api/v1/records/7"
	now := time.Now().Unix()
	seedLiveExchange(t, s, "backfill-proof", "backfill.example.test", targetURL, now)
	rec, err := pg.Exploration(expID).RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: taskID, Worker: "test", VulnClass: "IDOR", Name: "Backfill", Severity: "medium",
		Summary: "GET " + targetURL + " exposed a record", Evidence: "proof-body",
	})
	if err != nil {
		t.Fatal(err)
	}
	if tr, err := pg.GetFindingTraffic(context.Background(), rec.FindingID); err != nil || len(tr.Bindings) != 0 {
		t.Fatalf("fixture should be unbound: %v %+v", err, tr)
	}
	n, err := s.evidenceStore().AutoLinkUnboundFindings(context.Background(), 100)
	if err != nil || n < 1 {
		t.Fatalf("backfill linked=%d err=%v", n, err)
	}
	tr, err := pg.GetFindingTraffic(context.Background(), rec.FindingID)
	if err != nil || len(tr.Bindings) != 1 || tr.Bindings[0].Snapshot.SourceTrafficID != "backfill-proof" {
		t.Fatalf("backfill bindings=%+v err=%v", tr, err)
	}
}
