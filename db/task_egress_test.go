package db

import (
	"strings"
	"testing"
)

func TestTaskEgressRoutePersistence(t *testing.T) {
	d, taskID := offensiveTestDB(t)
	as := d.Assets()
	if got, err := as.GetTaskEgressRoute(taskID); err != nil || got != nil {
		t.Fatalf("empty route = %+v err=%v", got, err)
	}
	plan := []byte(`{"mode":"proxy","proxies":[{"id":"p1","scheme":"http","host":"127.0.0.1","port":8080}]}`)
	if err := as.SaveTaskEgressRoute(taskID, plan); err != nil {
		t.Fatal(err)
	}
	got, err := as.GetTaskEgressRoute(taskID)
	if err != nil || got == nil || len(got.Plan) == 0 {
		t.Fatalf("get = %+v err=%v", got, err)
	}
	plan2 := []byte(`{"mode":"direct"}`)
	if err := as.SaveTaskEgressRoute(taskID, plan2); err != nil {
		t.Fatal(err)
	}
	got, _ = as.GetTaskEgressRoute(taskID)
	if !strings.Contains(string(got.Plan), `"mode": "direct"`) && !strings.Contains(string(got.Plan), `"mode":"direct"`) {
		t.Fatalf("update plan = %s, want direct", got.Plan)
	}
	if err := as.SaveTaskEgressRoute(taskID, []byte("not-json")); err == nil {
		t.Fatal("expected invalid JSON rejection")
	}
	if err := as.SaveTaskEgressRoute(taskID, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := as.GetTaskEgressRoute(taskID); err != nil || got != nil {
		t.Fatalf("cleared route = %+v err=%v", got, err)
	}
}
