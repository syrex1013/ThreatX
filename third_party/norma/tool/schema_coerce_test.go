package tool

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCoerceInputRepairsCommonMismatches(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"limit":   map[string]any{"type": "integer"},
			"verbose": map[string]any{"type": "boolean"},
			"headers": map[string]any{"type": "object"},
			"tags":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"target":  map[string]any{"type": "string"},
		},
	}
	raw := json.RawMessage(`{"limit":"25","verbose":"true","headers":"{\"X-Test\":\"1\"}","tags":"one","target":42}`)
	out := CoerceInput(schema, raw)
	if err := ValidateInput(schema, out); err != nil {
		t.Fatalf("coerced input still invalid: %v (%s)", err, out)
	}
	var got struct {
		Limit   int     `json:"limit"`
		Verbose bool    `json:"verbose"`
		Headers map[string]string `json:"headers"`
		Tags    []string `json:"tags"`
		Target  string  `json:"target"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.Limit != 25 || !got.Verbose || got.Headers["X-Test"] != "1" || len(got.Tags) != 1 || got.Tags[0] != "one" || got.Target != "42" {
		t.Fatalf("unexpected coercion: %+v (%s)", got, out)
	}
	// A value that cannot be coerced is left for ValidateInput to reject.
	bad := CoerceInput(schema, json.RawMessage(`{"limit":"lots"}`))
	if err := ValidateInput(schema, bad); err == nil {
		t.Fatal("uncoercible input must still fail validation")
	}
}

func TestSchemaHintNamesRequiredAndTypes(t *testing.T) {
	schema := map[string]any{
		"type":     "object",
		"required": []any{"url"},
		"properties": map[string]any{
			"url":    map[string]any{"type": "string"},
			"items":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"params": map[string]any{"type": "object"},
		},
	}
	hint := SchemaHint(schema)
	for _, want := range []string{"url: string (required)", "items: array<integer>", "params: object"} {
		if !strings.Contains(hint, want) {
			t.Errorf("hint missing %q: %s", want, hint)
		}
	}
}
