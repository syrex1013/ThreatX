package traffic

import (
	"testing"
)

func TestStateTwinTransitionsUntestedAndLifecycle(t *testing.T) {
	st := NewStateTwinStore()
	st.Observe(1, TwinExchange{
		Method: "POST", URL: "https://app.example.com/api/orders",
		RequestHeaders: map[string]string{"Authorization": "Bearer a"}, RequestBody: `{"product":"x"}`,
		ResponseStatus: 201, ResponseBody: `{"order_id":"ord-123","status":"created"}`, SessionID: "s1",
	})
	st.Observe(1, TwinExchange{
		Method: "GET", URL: "https://app.example.com/api/orders/ord-123",
		RequestHeaders: map[string]string{"Authorization": "Bearer a"},
		ResponseStatus: 200, ResponseBody: `{"order_id":"ord-123","status":"paid"}`, SessionID: "s1",
	})
	sum := st.Summary(1)
	if sum.Nodes < 2 || sum.Transitions < 1 || sum.MutatingNodes < 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	trs := st.Transitions(1, 10)
	found := false
	for _, tr := range trs {
		if len(tr.SharedIdentifiers) > 0 || tr.Reason == "session_sequence" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected causal transition: %+v", trs)
	}
	skips := st.UntestedSkips(1, 10)
	if len(skips) == 0 {
		t.Fatal("expected untested follow-up transitions for mutating endpoint")
	}
	lc := st.ObjectLifecycle(1)
	if len(lc) == 0 {
		t.Fatal("expected object lifecycle")
	}
	if len(st.UntestedSkips(1, 1)) != 1 {
		t.Fatal("limit not honored")
	}
}

func TestStateTwinObservePassiveAndSchema(t *testing.T) {
	st := NewStateTwinStore()
	st.ObservePassive(2, PassiveExchange{
		Method: "POST", URL: "https://api.example.com/login", Host: "api.example.com",
		ResponseStatus: 200, ResponseBody: []byte(`{"session_id":"abc123"}`),
	})
	st.ObserveSchema(2, SchemaRecord{Method: "GET", URL: "https://api.example.com/login", ResponseStatus: 200, ResponseBody: `{}`})
	sum := st.Summary(2)
	if sum.Nodes != 2 {
		t.Fatalf("nodes=%d", sum.Nodes)
	}
	if sum.Roles == nil || len(sum.Roles) == 0 {
		t.Fatal("roles missing")
	}
}
