package wechat

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzeDirectoryExtractsEndpointsSecretsAndRedacts(t *testing.T) {
	dir := t.TempDir()
	src := `const api = "https://api.example.com/v1/user";` + "\n" +
		`const key = "AKIAIOSFODNN7EXAMPLE"; // secret-like
const apiKey = "0123456789abcdef0123456789abcdef";
`
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	rep, err := AnalyzeDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Endpoints) == 0 {
		t.Fatalf("expected endpoints, got %+v", rep)
	}
	found := false
	for _, e := range rep.Endpoints {
		if e.URL == "https://api.example.com/v1/user" {
			found = true
		}
	}
	if !found {
		t.Fatalf("endpoint missing: %+v", rep.Endpoints)
	}
	for _, s := range rep.Secrets {
		if s.Redacted == "AKIAIOSFODNN7EXAMPLE" || s.Redacted == "0123456789abcdef0123456789abcdef" {
			t.Fatalf("secret returned unredacted: %+v", s)
		}
	}
}

func TestABPlanRequiresApprovalAndTargets(t *testing.T) {
	ep := Endpoint{Kind: "url", URL: "https://api.example.com/v1/user/1", Method: "GET"}
	if _, err := PlanABTests(ABTestPlanOptions{Endpoints: []Endpoint{ep}}); err == nil {
		t.Fatal("expected approval required")
	}
	if _, err := PlanABTests(ABTestPlanOptions{Endpoints: []Endpoint{ep}, Approved: true}); err == nil {
		t.Fatal("expected approved_targets required")
	}
	plan, err := PlanABTests(ABTestPlanOptions{
		Endpoints: []Endpoint{ep}, Approved: true,
		ApprovedTargets: []string{"api.example.com"},
		IdentityA:       "alice-token", IdentityB: "bob-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan == nil || len(plan.Cases) == 0 {
		t.Fatalf("expected planned cases: %+v", plan)
	}
}
