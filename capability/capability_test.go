package capability

import "testing"

func TestPlanMatchesTypedComposition(t *testing.T) {
	redirect, _ := ComponentFor(1, "open_redirect", "open redirect")
	cred, _ := ComponentFor(2, "auth_token", "token leak")
	matches, gaps := Plan([]Component{redirect, cred}, 4)
	if len(matches) != 1 {
		t.Fatalf("matches = %+v, gaps = %+v", matches, gaps)
	}
	m := matches[0]
	if m.Rule.ID != "redirect-credential" || len(m.Sources) != 2 {
		t.Fatalf("unexpected match: %+v", m)
	}
	if m.Sources[0].ID != 1 || m.Sources[1].ID != 2 {
		t.Fatalf("unexpected source order: %+v", m.Sources)
	}
}

func TestPlanEmitsGapForMissingPrecondition(t *testing.T) {
	redirect, _ := ComponentFor(1, "open_redirect", "open redirect")
	matches, gaps := Plan([]Component{redirect}, 4)
	if len(matches) != 0 {
		t.Fatalf("expected no complete match, got %+v", matches)
	}
	found := false
	for _, g := range gaps {
		if g.Rule.ID == "redirect-credential" {
			found = true
			if len(g.Missing) != 1 || g.Missing[0] != A("hold", "credential") {
				t.Fatalf("missing = %+v", g.Missing)
			}
		}
	}
	if !found {
		t.Fatalf("expected redirect-credential gap, got %+v", gaps)
	}
}

func TestObjectMustMatch(t *testing.T) {
	if !satisfies(A("hold", "credential"), A("hold", "credential")) {
		t.Fatal("same object must satisfy")
	}
	if satisfies(A("hold", "account"), A("hold", "credential")) {
		t.Fatal("different objects must not satisfy")
	}
	if !satisfies(A("hold", "*"), A("hold", "credential")) {
		t.Fatal("wildcard object must satisfy")
	}
}

func TestProfileAliases(t *testing.T) {
	if p, ok := ProfileFor("SQL Injection"); ok {
		t.Fatalf("unexpected profile for sqli: %+v", p)
	}
	if p, ok := ProfileFor("stored_xss"); !ok || p.Class != "self_xss" {
		t.Fatalf("stored_xss alias: %+v %v", p, ok)
	}
}
