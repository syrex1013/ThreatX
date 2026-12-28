package probe

import "testing"

func TestBypassVariantsBounded(t *testing.T) {
	kinds := []string{"sqli", "xss", "traversal", "cloudflare"}
	for _, k := range kinds {
		vs := BypassVariants(k)
		if len(vs) == 0 || len(vs) > 15 {
			t.Fatalf("%s: unexpected variant count %d", k, len(vs))
		}
		for _, v := range vs {
			if v.Kind == "" || v.Technique == "" || v.Payload == "" {
				t.Fatalf("incomplete variant: %+v", v)
			}
		}
	}
	if len(BypassVariants("unknown")) != 0 {
		t.Fatal("unknown kind must return none")
	}
}
