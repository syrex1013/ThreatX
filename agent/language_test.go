package agent

import (
	"strings"
	"testing"
)

func TestNormalizeAndBlockAgentLanguage(t *testing.T) {
	for in, want := range map[string]string{"": "auto", "auto": "auto", "pl": "pl", "pl-PL": "pl", "zh-cn": "zh-CN", "EN_us": "en", "vi": "vi", "tr": "tr"} {
		got, ok := NormalizeAgentLanguage(in)
		if !ok || got != want {
			t.Errorf("NormalizeAgentLanguage(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	if _, ok := NormalizeAgentLanguage("xx"); ok {
		t.Error("expected unknown language rejected")
	}
	if AgentLanguageBlock("auto") != "" {
		t.Error("auto should not add a block")
	}
	pl := AgentLanguageBlock("pl")
	if !strings.Contains(pl, "Polish") || !strings.Contains(pl, "verbatim") {
		t.Errorf("Polish block missing content: %q", pl)
	}
	// resolver drives CurrentAgentLanguage and WithAgentLanguageBlock
	SetAgentLanguageResolver(func() string { return "pl" })
	defer SetAgentLanguageResolver(nil)
	base := []string{"base system"}
	out := WithAgentLanguageBlock(base)
	if len(out) != 2 || !strings.Contains(out[1], "Polish") || len(base) != 1 {
		t.Fatalf("WithAgentLanguageBlock = %#v", out)
	}
	// idempotent
	out2 := WithAgentLanguageBlock(out)
	if len(out2) != 2 {
		t.Fatalf("block appended twice: %#v", out2)
	}
	SetAgentLanguageResolver(func() string { return "auto" })
	if got := WithAgentLanguageBlock(base); len(got) != 1 {
		t.Fatalf("auto should not change prompt: %#v", got)
	}
}
