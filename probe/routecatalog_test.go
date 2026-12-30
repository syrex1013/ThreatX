package probe

import "testing"

func TestExtractCatalogRoutesOpenAPIAndJS(t *testing.T) {
	openapi := `{"openapi":"3.0.0","paths":{"/v1/users":{"get":{},"post":{}},"/v1/login":{"post":{}}}}`
	got := ExtractCatalogRoutes("https://api.example.test/openapi.json", openapi, "openapi")
	if len(got) < 3 {
		t.Fatalf("openapi routes = %#v, want at least 3", got)
	}
	js := `fetch("/api/orders"); const u = "https://api.example.test/v2/items";`
	got = ExtractCatalogRoutes("https://app.example.test/", js, "bundle.js")
	found := map[string]bool{}
	for _, r := range got {
		found[r.URL] = true
	}
	if !found["https://app.example.test/api/orders"] || !found["https://api.example.test/v2/items"] {
		t.Fatalf("js routes = %#v", got)
	}
}

func TestDeadHostReason(t *testing.T) {
	if DeadHostReason("lookup gone.example: no such host", 0, "") != "nxdomain" {
		t.Fatal("expected nxdomain")
	}
	if DeadHostReason("", 530, "error code: 1016") != "cf-1016" {
		t.Fatal("expected cf-1016")
	}
	if DeadHostReason("", 200, "ok") != "" {
		t.Fatal("live host must not be marked dead")
	}
}
