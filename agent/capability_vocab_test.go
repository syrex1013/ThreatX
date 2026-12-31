package agent

import "testing"

func TestCapabilityBaseVerbVocabulary(t *testing.T) {
	for verb, wantBase := range map[string]string{
		"read":              "read",
		"read_enrolment":    "read",
		"impersonate_edge":  "impersonate",
		"supersede_cert":    "supersede",
		"present_enrolment": "present",
		"access_origin":     "access",
		"Execute_Code":      "execute",
	} {
		base, ok := capabilityBaseVerb(verb)
		if !ok || base != wantBase {
			t.Fatalf("capabilityBaseVerb(%q) = %q,%v want %s,true", verb, base, ok, wantBase)
		}
	}
	for _, verb := range []string{"", "read enrolment", "read-enrolment", "do stuff", "frobnicate_x", "_read", "read_", "read__x", "9read"} {
		if _, ok := capabilityBaseVerb(verb); ok {
			t.Fatalf("capabilityBaseVerb(%q) accepted, want rejected", verb)
		}
	}
}

func TestPerTaskCapabilityStrictRejectsMissingGains(t *testing.T) {
	SetCapabilityStrictMode(false) // global shadow forced off-state? override=1 forces shadow
	defer ResetCapabilityStrictMode()
	// Global override 1 forces shadow even for a strict task (test seam).
	ts := NewToolSet(nil, "planner")
	ts.SetCapabilityStrict(true)
	if ts.capabilityStrictOn() {
		t.Fatal("global shadow override must win over per-task flag")
	}
	ResetCapabilityStrictMode()
	if !ts.capabilityStrictOn() {
		t.Fatal("per-task strict flag must enable strict mode")
	}
	if _, err := ts.checkIntentCapabilities(intentItem{Summary: "probe without gains"}); err == nil {
		t.Fatal("strict task must reject intent without gains")
	}
	shadow := NewToolSet(nil, "planner")
	if _, err := shadow.checkIntentCapabilities(intentItem{Summary: "probe without gains"}); err != nil {
		t.Fatalf("shadow task must not reject: %v", err)
	}
}

func TestChainNextVerbsRules(t *testing.T) {
	cases := map[string]string{
		"read": "write", "leak": "access", "impersonate": "escalate",
		"upload": "execute", "inject": "execute", "bypass": "access",
		"execute": "extract", "pivot": "access", "forge": "impersonate",
	}
	for base, want := range cases {
		found := false
		for _, n := range capabilityNextVerbs(base) {
			if n == want {
				found = true
			}
			if _, ok := capabilityBaseVerb(n); !ok {
				t.Fatalf("capabilityNextVerbs(%s) contains non-vocab verb %q", base, n)
			}
		}
		if !found {
			t.Fatalf("capabilityNextVerbs(%s) missing %s: %v", base, want, capabilityNextVerbs(base))
		}
	}
	if got := capabilityNextVerbs("frobnicate"); got != nil {
		t.Fatalf("unknown base must have no rules, got %v", got)
	}
}

func TestParseChainReviewFinding(t *testing.T) {
	id, ok := parseChainReviewFinding("Chain review finding #42 (sqli): compose...")
	if !ok || id != 42 {
		t.Fatalf("parse = %d,%v want 42,true", id, ok)
	}
	for _, s := range []string{"Chain review finding #x (sqli)", "unrelated intent", "Chain review finding #"} {
		if _, ok := parseChainReviewFinding(s); ok {
			t.Fatalf("parseChainReviewFinding(%q) accepted, want rejected", s)
		}
	}
}
