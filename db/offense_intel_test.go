package db

import (
	"testing"
	"time"
)

func TestOffenseIntelRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("offense intel", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	if err := d.MarkDeadHost(tk.ID, "Gone.Example", "nxdomain", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	dead, err := d.ListDeadHosts(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(dead) != 1 || dead[0].Host != "gone.example" || dead[0].Reason != "nxdomain" {
		t.Fatalf("dead hosts = %#v", dead)
	}

	if err := d.UpsertRouteCatalog(tk.ID, []RouteCatalogEntry{{
		Method: "get", URL: "https://app.example/api", Source: "js", Confidence: "js",
	}}); err != nil {
		t.Fatal(err)
	}
	routes, err := d.ListRouteCatalog(tk.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0].Method != "GET" {
		t.Fatalf("routes = %#v", routes)
	}

	role, err := d.EnsureAuthRole(tk.ID, "userA")
	if err != nil || role.Label != "userA" {
		t.Fatalf("role = %#v err=%v", role, err)
	}
	if err := d.RecordAuthCheck(tk.ID, AuthCheck{RoleLabel: "userA", URL: "https://app.example/api", Status: 403, Outcome: "denied"}); err != nil {
		t.Fatal(err)
	}
	checks, err := d.ListAuthChecks(tk.ID, 10)
	if err != nil || len(checks) != 1 {
		t.Fatalf("checks = %#v err=%v", checks, err)
	}

	p, err := d.NoteHostSignal(tk.ID, "app.example", 429, time.Second, false)
	if err != nil || p.MinIntervalMS < 500 {
		t.Fatalf("rate policy = %#v err=%v", p, err)
	}
}
