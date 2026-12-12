package agent

import "testing"

func TestRouteSkillsForIntent(t *testing.T) {
	entries := []SkillIndexEntry{
		{Name: "api-recon", Description: "map the API surface: endpoints, versions, schemas"},
		{Name: "web-authz-testing", Description: "authorization flaws: IDOR, privilege escalation, tenant isolation"},
		{Name: "pentest-injection-classes", Description: "injection classes across protocols: SQLi, XSS, command injection"},
		{Name: "cloud-iam-audit", Description: "cloud IAM review"},
		{Name: "mobile-app-testing", Description: "android and ios app testing"},
	}
	got := routeSkillsForIntent("Test SQL injection on /search?id=", []string{"sqli"}, entries, 5)
	if len(got) == 0 || got[0].Name != "pentest-injection-classes" {
		t.Fatalf("sqli intent routed to %v, want pentest-injection-classes first", routedNames(got))
	}
	got = routeSkillsForIntent("Check IDOR on order objects", nil, entries, 5)
	if len(got) == 0 || got[0].Name != "web-authz-testing" {
		t.Fatalf("idor intent routed to %v, want web-authz-testing first", routedNames(got))
	}
	got = routeSkillsForIntent("Enumerate subdomains of the target", nil, []SkillIndexEntry{{Name: "bbot-recon", Description: "bbot based discovery"}}, 5)
	if len(got) != 1 || got[0].Name != "bbot-recon" {
		t.Fatalf("recon intent routed to %v, want bbot-recon", routedNames(got))
	}
	if got := routeSkillsForIntent("anything", nil, nil, 5); got != nil {
		t.Fatalf("no entries must route nil, got %v", got)
	}
	if got := routeSkillsForIntent("sql injection", nil, entries, 0); got != nil {
		t.Fatalf("limit 0 must route nil, got %v", got)
	}
}

func routedNames(es []SkillIndexEntry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Name
	}
	return out
}
