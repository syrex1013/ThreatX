package surfaces

import "testing"

func TestWorkflowsAndCommandPlan(t *testing.T) {
	ws := Workflows()
	if len(ws) < 5 {
		t.Fatalf("expected workflows, got %d", len(ws))
	}
	cats := map[string]bool{}
	for _, w := range ws {
		cats[w.Category] = true
		if w.Name == "" || len(w.SafeProbes) == 0 || len(w.Evidence) == 0 {
			t.Fatalf("bad workflow: %+v", w)
		}
	}
	for _, c := range []string{"iot", "satellite", "wireless", "hardware", "smart-contract"} {
		if !cats[c] {
			t.Fatalf("missing category %s", c)
		}
	}
	plan, err := CommandPlan(ws[0], "target.local")
	if err != nil || len(plan) == 0 || plan[0] != "mosquitto_sub" {
		t.Fatalf("plan=%v err=%v", plan, err)
	}
	if _, err := CommandPlan(ws[0], ""); err == nil {
		t.Fatal("expected target required")
	}
}
