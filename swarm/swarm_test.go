package swarm

import (
	"testing"
	"time"
)

func TestCoordinatorNodesAssignments(t *testing.T) {
	c := NewCoordinator()
	if err := c.RegisterNode(Node{ID: "n1", URL: "http://n1", Capacity: 1}); err != nil {
		t.Fatal(err)
	}
	if err := c.RegisterNode(Node{ID: "n2", Capacity: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Assign("t1", "", 5, "high priority"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Assign("t2", "", 1, "low"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Assign("t3", "", 1, "overflow"); err == nil {
		t.Fatal("expected capacity error")
	}
	if _, err := c.Assign("t1", "n2", 1, "dup"); err == nil {
		t.Fatal("expected duplicate task error")
	}
	as := c.Assignments()
	if len(as) != 2 {
		t.Fatalf("assignments = %+v", as)
	}
	if err := c.CompleteAssignment(as[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Assign("t3", "", 1, "after free"); err != nil {
		t.Fatalf("assign after free: %v", err)
	}
	// Heartbeat and expiry
	if err := c.Heartbeat("n1"); err != nil {
		t.Fatal(err)
	}
	ns := c.Nodes(time.Now().Add(2 * time.Minute))
	for _, n := range ns {
		if n.Active {
			t.Fatalf("expected stale nodes: %+v", n)
		}
	}
	if err := c.Heartbeat("missing"); err == nil {
		t.Fatal("expected unknown node error")
	}
}

func TestSchedulesAndDrift(t *testing.T) {
	c := NewCoordinator()
	s, err := c.AddSchedule(Schedule{Name: "nightly", Targets: []string{"https://a.test"}, IntervalSeconds: 60, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Due(time.Now().Add(2*time.Minute))) != 1 {
		t.Fatal("expected due schedule")
	}
	if len(c.Due(time.Now())) != 0 {
		t.Fatal("schedule should not be due yet")
	}
	if err := c.MarkRun(s.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	ss := c.Schedules()
	if len(ss) != 1 || ss[0].Runs != 1 {
		t.Fatalf("schedules = %+v", ss)
	}
	if !c.RemoveSchedule(s.ID) {
		t.Fatal("remove failed")
	}

	prev := []EndpointFingerprint{{Method: "GET", Path: "/a", Status: 200, BodyHash: "h1", ContentType: "json"}, {Method: "GET", Path: "/old", Status: 200}}
	cur := []EndpointFingerprint{{Method: "GET", Path: "/a", Status: 500, BodyHash: "h2", ContentType: "json"}, {Method: "POST", Path: "/new", Status: 201}}
	d := Diff(prev, cur)
	if len(d.Added) != 1 || d.Added[0].Path != "/new" || len(d.Removed) != 1 || d.Removed[0].Path != "/old" || len(d.Changed) != 1 || len(d.Changed[0].Fields) != 2 {
		t.Fatalf("drift = %+v", d)
	}
}

func TestWebhookSignatureAndAssets(t *testing.T) {
	body := []byte(`{"source":"fofa","data":{"domains":["new.example.com","https://api.new.example.com/x"],"targets":["192.0.2.10"]}}`)
	sig := SignPayload("secret", body)
	res := ParseTrigger(body, "secret", "sha256="+sig)
	if !res.Accepted || len(res.Assets) != 3 || res.Source != "fofa" {
		t.Fatalf("trigger = %+v", res)
	}
	if bad := ParseTrigger(body, "secret", "deadbeef"); bad.Accepted || bad.Error == "" {
		t.Fatalf("expected bad signature: %+v", bad)
	}
	if empty := ParseTrigger([]byte(`{"source":"x","foo":"bar"}`), "", ""); empty.Accepted || empty.Error == "" {
		t.Fatalf("expected no-assets error: %+v", empty)
	}
}
