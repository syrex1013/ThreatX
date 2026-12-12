package agent

import "testing"

func TestAddNucleiCollectsOnlyHighCritical(t *testing.T) {
	s := newScanIngest()
	s.addNuclei([]byte(`{"template-id":"cve-2021-test","info":{"name":"Test CVE","severity":"critical"},"host":"https://example.com","matched-at":"https://example.com/login"}`))
	s.addNuclei([]byte(`{"template-id":"medium-thing","info":{"name":"Medium","severity":"medium"},"host":"https://example.com","matched-at":"https://example.com/x"}`))
	s.addNuclei([]byte(`{"template-id":"sqli-test","info":{"name":"SQLi","severity":"high"},"host":"app.example.com","matched-at":"https://app.example.com/?id=1"}`))
	if len(s.NucleiHigh) != 2 {
		t.Fatalf("NucleiHigh = %d hits, want 2 (critical+high only): %+v", len(s.NucleiHigh), s.NucleiHigh)
	}
	if s.NucleiHigh[0].TemplateID != "cve-2021-test" || s.NucleiHigh[0].Severity != "critical" || s.NucleiHigh[0].Host != "example.com" {
		t.Fatalf("first hit = %+v, want cve-2021-test/critical/example.com", s.NucleiHigh[0])
	}
	if s.NucleiHigh[1].TemplateID != "sqli-test" || s.NucleiHigh[1].Host != "app.example.com" {
		t.Fatalf("second hit = %+v, want sqli-test on app.example.com", s.NucleiHigh[1])
	}
}

func TestRaiseNucleiHypothesesNoStoreNoop(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	hyps, intents := ts.raiseNucleiHypotheses([]nucleiHighHit{{TemplateID: "x", Severity: "high", Host: "example.com"}})
	if hyps != 0 || intents != 0 {
		t.Fatalf("no-store raiser = %d/%d, want 0/0", hyps, intents)
	}
}
