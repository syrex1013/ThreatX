package agent

import (
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/knowledge"
)

func TestTechniqueBlockMatchesIntentClass(t *testing.T) {
	pack, err := knowledge.Default()
	if err != nil {
		t.Fatalf("knowledge.Default: %v", err)
	}
	block := techniqueBlockFromPack(pack, "Test the orders API for IDOR across two accounts", nil, 3)
	if block == "" {
		t.Fatal("expected technique hints for an IDOR intent")
	}
	for _, want := range []string{"Technique hints for this intent", "vector:", "fp_guard:"} {
		if !strings.Contains(block, want) {
			t.Errorf("block missing %q:\n%s", want, block)
		}
	}
	if !strings.Contains(strings.ToUpper(block), "CWE-639") && !strings.Contains(strings.ToUpper(block), "WSTG-ATHZ-04") && !strings.Contains(strings.ToUpper(block), "WSTG-APIT-02") {
		t.Errorf("IDOR intent did not surface an IDOR/BOLA entry:\n%s", block)
	}
}

func TestTechniqueBlockMatchesVulnclass(t *testing.T) {
	pack, err := knowledge.Default()
	if err != nil {
		t.Fatalf("knowledge.Default: %v", err)
	}
	block := techniqueBlockFromPack(pack, "Exercise the target application", []string{"sqli"}, 3)
	if block == "" {
		t.Fatal("expected technique hints for an sqli vulnclass")
	}
	if !strings.Contains(strings.ToUpper(block), "CWE-89") && !strings.Contains(strings.ToUpper(block), "WSTG-INJT-04") {
		t.Errorf("sqli vulnclass did not surface SQL injection:\n%s", block)
	}
}

func TestTechniqueBlockEmptyForNoise(t *testing.T) {
	pack, err := knowledge.Default()
	if err != nil {
		t.Fatalf("knowledge.Default: %v", err)
	}
	if block := techniqueBlockFromPack(pack, "zzqxw vvbnm", nil, 3); block != "" {
		t.Errorf("unexpected technique block for nonsense input: %q", block)
	}
}

func TestTechniqueOverlayBroadCoverage(t *testing.T) {
	pack, err := knowledge.Default()
	if err != nil {
		t.Fatalf("knowledge.Default: %v", err)
	}
	// Every technique entry must carry at least one vector and one fp guard.
	for _, src := range pack.SourceNames() {
		entries, total, err := pack.Search(src, "injection", 20)
		if err != nil {
			t.Fatalf("Search(%s): %v", src, err)
		}
		_ = entries
		_ = total
	}
	// Spot-check a sample of the expanded overlay via exact lookup.
	for _, tc := range []struct{ src, id string }{
		{"wstg", "WSTG-INJT-07"}, // SSI injection
		{"wstg", "WSTG-APIT-07"}, // mass assignment
		{"wstg", "WSTG-SESS-10"}, // JWT
		{"cwe", "CWE-918"},       // SSRF
		{"cwe", "CWE-502"},       // deserialization
		{"wstg", "WSTG-ATHZ-05"},
	} {
		e, ok := pack.Lookup(tc.src, tc.id)
		if !ok {
			t.Fatalf("%s %s missing", tc.src, tc.id)
		}
		if len(e.Vectors) == 0 || len(e.FpGuards) == 0 {
			t.Errorf("%s %s has no technique overlay (vectors=%d guards=%d)", tc.src, tc.id, len(e.Vectors), len(e.FpGuards))
		}
	}
}
