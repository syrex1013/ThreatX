package traffic

import (
	"strings"
	"testing"
)

func TestInferOpenAPIAndDiff(t *testing.T) {
	records := []SchemaRecord{
		{Method: "GET", URL: "https://api.acme.test/api/users/42?include=roles&active=true", RequestHeaders: map[string][]string{"X-Tenant": {"t1"}}, ResponseStatus: 200, ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}}, ResponseBody: `{"id":42,"email":"a@b.c"}`},
		{Method: "GET", URL: "https://api.acme.test/api/users/43?include=roles", RequestHeaders: map[string][]string{"X-Tenant": {"t2"}}, ResponseStatus: 404, ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}}, ResponseBody: `{"error":"not found"}`},
		{Method: "POST", URL: "https://api.acme.test/api/orders", RequestHeaders: map[string][]string{"Content-Type": {"application/json"}}, RequestBody: `{"item":"x","qty":2,"meta":{"vip":true}}`, ResponseStatus: 201, ResponseBody: `{"id":9}`},
	}
	doc := InferOpenAPI(records)
	paths := doc["paths"].(map[string]any)
	u := paths["/api/users/{id}"].(map[string]any)
	get := u["get"].(map[string]any)
	params := get["parameters"].([]any)
	names := map[string]bool{}
	for _, p := range params {
		pm := p.(map[string]any)
		names[pm["in"].(string)+":"+pm["name"].(string)] = true
	}
	for _, want := range []string{"path:id", "query:include", "query:active", "header:X-Tenant"} {
		if !names[want] {
			t.Errorf("missing inferred param %s in %+v", want, names)
		}
	}
	responses := get["responses"].(map[string]any)
	if responses["200"] == nil || responses["404"] == nil {
		t.Fatalf("responses missing: %+v", responses)
	}
	order := paths["/api/orders"].(map[string]any)["post"].(map[string]any)
	if order["requestBody"] == nil {
		t.Fatal("missing requestBody schema")
	}
	published := map[string]any{
		"openapi": "3.0.3",
		"paths": map[string]any{
			"/api/users/{id}": map[string]any{
				"get": map[string]any{
					"parameters": []any{map[string]any{"name": "id", "in": "path"}, map[string]any{"name": "include", "in": "query"}},
					"responses":  map[string]any{"200": map[string]any{"description": "ok"}},
				},
			},
			"/api/health": map[string]any{"get": map[string]any{"responses": map[string]any{"200": map[string]any{}}}},
		},
	}
	diff := DiffSchemas(doc, published)
	if len(diff.UndocumentedEndpoints) != 1 || diff.UndocumentedEndpoints[0].Path != "/api/orders" {
		t.Fatalf("undocumented endpoints = %+v", diff.UndocumentedEndpoints)
	}
	if len(diff.UnobservedEndpoints) != 1 || diff.UnobservedEndpoints[0].Path != "/api/health" {
		t.Fatalf("unobserved endpoints = %+v", diff.UnobservedEndpoints)
	}
	shadow := map[string]bool{}
	for _, p := range diff.UndocumentedParams {
		shadow[p.Path+" "+p.In+":"+p.Name] = true
	}
	for _, want := range []string{"/api/users/{id} query:active", "/api/users/{id} header:X-Tenant"} {
		if !shadow[want] {
			t.Errorf("missing undocumented param %s in %+v", want, diff.UndocumentedParams)
		}
	}
	if len(diff.ShadowedEndpoints) == 0 {
		t.Fatal("expected shadowed endpoint for undocumented params")
	}
	if len(diff.StatusChanges) == 0 || !strings.Contains(strings.Join(diff.StatusChanges, " "), "404") {
		t.Logf("status changes: %+v", diff.StatusChanges)
	}
	tests := GenerateTests(diff)
	if len(tests) < 3 {
		t.Fatalf("tests = %+v", tests)
	}
	foundQuery := false
	for _, ts := range tests {
		if ts.Query["active"] == "threatx_probe" {
			foundQuery = true
		}
	}
	if !foundQuery {
		t.Fatalf("expected query shadow test: %+v", tests)
	}
}
