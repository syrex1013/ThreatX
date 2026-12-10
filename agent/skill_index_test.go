package agent

import (
	"fmt"
	"strings"
	"testing"
)

func TestSkillIndexBlock_ListsNamesAndRule(t *testing.T) {
	block := SkillIndexBlock([]SkillIndexEntry{
		{Name: "web-authz-testing", Description: "authorization flaws: IDOR, privilege escalation, tenant isolation"},
		{Name: "api-recon", Description: "map the API surface: endpoints, versions, schemas"},
		{Name: "pentest-injection-classes", Description: "injection classes across protocols"},
	})
	for _, want := range []string{"api-recon", "pentest-injection-classes", "web-authz-testing"} {
		if !strings.Contains(block, want) {
			t.Fatalf("index misses %q:\n%s", want, block)
		}
	}
	// Trigger descriptions are what let the model match an intent to a
	// skill; names alone stay inert (12 Skill calls in 2916 LLM calls).
	if !strings.Contains(block, "map the API surface") {
		t.Fatalf("index misses trigger description:\n%s", block)
	}
	// The rule is what makes the agent open one.
	if !strings.Contains(block, "Skill tool") || !strings.Contains(block, `"<skill>"`) {
		t.Fatalf("index misses the invoke rule:\n%s", block)
	}
	if strings.Index(block, "api-recon") > strings.Index(block, "web-authz-testing") {
		t.Fatalf("names are not sorted:\n%s", block)
	}
	// One entry per line: "- name: description".
	if !strings.Contains(block, "- api-recon: map the API surface") {
		t.Fatalf("entry line malformed:\n%s", block)
	}
}

func TestSkillIndexBlock_Empty(t *testing.T) {
	if got := SkillIndexBlock(nil); got != "" {
		t.Fatalf("no skills must render nothing, got %q", got)
	}
	// An agent without skills keeps its previous prompt byte-for-byte.
	sys, boundary := deferredSystem("SYS", DeferredInfo{})
	if len(sys) != 1 || sys[0] != "SYS" || boundary != 0 {
		t.Fatalf("expected [SYS],0 — got %v,%d", sys, boundary)
	}
}

func TestSkillIndexBlock_Caps(t *testing.T) {
	var entries []SkillIndexEntry
	for i := range 200 {
		entries = append(entries, SkillIndexEntry{
			Name:        fmt.Sprintf("skill-with-a-long-name-%03d", i),
			Description: strings.Repeat("trigger ", 30),
		})
	}
	block := SkillIndexBlock(entries)
	if !strings.Contains(block, "more, all listed in the Skill tool") {
		t.Fatalf("cap must announce the hidden entries:\n%s", block)
	}
	if got := len(block); got > skillIndexMax+400 {
		t.Fatalf("block not bounded: %d bytes", got)
	}
	// The cap must cut on an entry boundary, never mid-name or mid-line:
	// every line after the rule header is a whole "- name: desc…" entry
	// or the trailing "(+N more…)" note.
	lines := strings.Split(strings.TrimSpace(block), "\n")
	for _, line := range lines[1:] {
		if strings.HasPrefix(line, "(+") {
			continue
		}
		if !strings.HasPrefix(line, "- skill-with-a-long-name-") || !strings.Contains(line, ": trigger") {
			t.Fatalf("cut mid-entry: %q", line)
		}
	}
}

func TestDeferredSystem_IncludesSkillIndex(t *testing.T) {
	def := DeferredInfo{SkillIndex: SkillIndexBlock([]SkillIndexEntry{{Name: "api-recon", Description: "map the API surface"}})}
	sys, _ := deferredSystem("SYS", def)
	if !strings.Contains(sys[0], "api-recon") {
		t.Fatalf("skill index must reach the system prompt:\n%s", sys[0])
	}
}

// The cached-prefix path assembles the same text in two segments; the split must
// stay byte-identical to the unsplit prompt, index included, or sibling workers
// lose the shared prefix they are supposed to share.
func TestAssembleWorkerSystem_SkillIndexKeepsSplitIdentical(t *testing.T) {
	def := DeferredInfo{
		FindingGuidance: "\n\nGUIDANCE",
		SkillIndex:      SkillIndexBlock([]SkillIndexEntry{{Name: "api-recon", Description: "map the API surface"}, {Name: "web-authz-testing", Description: "authorization flaws"}}),
		GlobalNames:     []string{"mcp__browser__navigate"},
	}
	unsplit, _ := deferredSystem("STATIC"+"\n\nDYN", def)
	split, boundary := assembleWorkerSystem("STATIC", "\n\nDYN", def, true)
	if boundary != 1 {
		t.Fatalf("boundary=%d want 1", boundary)
	}
	if got, want := strings.Join(split, "\n\n"), strings.Join(unsplit, "\n\n"); got != want {
		t.Fatalf("split prompt differs from unsplit:\n--- split\n%s\n--- unsplit\n%s", got, want)
	}
	if !strings.Contains(split[1], "api-recon") {
		t.Fatalf("index must land in the dynamic segment:\n%s", split[1])
	}
}
