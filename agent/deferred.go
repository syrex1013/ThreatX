package agent

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// deferredSystem builds an agent's system-prompt segments and cache boundary from
// its DeferredInfo. When globally-available MCP tools are present, their names + a
// "prefer core tools" instruction render into a <available-deferred-tools> block
// placed as the LAST system-prompt segment, with DynamicBoundary set so the whole
// (session-fixed) system prompt — including the block — is cached (design doc
// §2.1 / C1). Skill-gated MCP names are NOT in this block; they surface when their
// skill loads. Returns a single plain segment + boundary 0 when there is no global
// block to add.
func deferredSystem(sysText string, def DeferredInfo) (system []string, boundary int) {
	sysText += def.FindingGuidance + def.SkillIndex
	block := actool.RenderDeferredToolsBlock(def.GlobalNames)
	if block == "" {
		return []string{sysText}, 0
	}
	system = []string{sysText, block}
	boundary = len(system) // b >= len → whole system prompt cached (SDK guard)
	return system, boundary
}

// skillIndexMax bounds the prompt skill index. Entries carry a clipped
// trigger description (see SkillIndexBlock), so the bound is sized for
// 100+ skills: every visible skill must reach the prompt — a name the
// model never sees cannot be invoked, and a name without its trigger
// text cannot be matched to an intent. The tail note keeps the bound
// honest if a future skill set outgrows it.
const skillIndexMax = 16000

// skillIndexDescRunes bounds one entry's description in the index.
// Frontmatter descriptions run to paragraphs; the first ~100 runes carry
// the what/when trigger the model matches against, and the full text is
// loaded with the skill anyway when it is invoked.
const skillIndexDescRunes = 100

// SkillIndexEntry is one row of the prompt skill index: the invocation
// name the model passes to the Skill tool, plus its trigger description.
type SkillIndexEntry struct {
	Name        string
	Description string
}

// SkillIndexBlock renders the agent's skills as a system-prompt block.
//
// The Skill tool's own description already carries the listing, but a
// description is only read once the model decides to open the tool: on a
// live run the agent called Skill zero times while the listing sat unread
// in one tool description — a system prompt is what every turn looks at.
// Names alone proved insufficient next: with 107 skills assigned and a
// names-only index, the worker called Skill 12 times across 2916 LLM
// calls, and the byte cap hid the alphabetically-last names entirely.
// So each entry carries its clipped trigger description, and the cap is
// sized to the full set. Returns "" for an agent without skills, so its
// prompt is unchanged.
func SkillIndexBlock(entries []SkillIndexEntry) string {
	if len(entries) == 0 {
		return ""
	}
	sorted := append([]SkillIndexEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var b strings.Builder
	shown := 0
	for _, e := range sorted {
		line := "- " + e.Name
		if d := clipSkillDesc(e.Description); d != "" {
			line += ": " + d
		}
		sep := 0
		if shown > 0 {
			sep = 1 // "\n"
		}
		if b.Len()+sep+len(line) > skillIndexMax {
			break
		}
		if shown > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
		shown++
	}
	tail := ""
	if hidden := len(sorted) - shown; hidden > 0 {
		tail = fmt.Sprintf("\n(+%d more, all listed in the Skill tool)", hidden)
	}
	return "\n\n**Skills available to you** — before hunting a class of weakness, invoke the matching skill with the Skill tool (`Skill {\"name\": \"<skill>\"}`) and follow its phases; where the skill and your own plan disagree, the skill wins.\n" +
		b.String() + tail
}

// clipSkillDesc collapses whitespace and clips to skillIndexDescRunes
// runes (plus an ellipsis), keeping one index entry on one prompt line.
func clipSkillDesc(d string) string {
	d = strings.Join(strings.Fields(d), " ")
	r := []rune(d)
	if len(r) > skillIndexDescRunes {
		return string(r[:skillIndexDescRunes]) + "…"
	}
	return d
}

// seedUnlockFromHistory replays prior Skill() invocations in the conversation so
// their skill-gated MCPs are re-unlocked on a resumed session (design doc C2). The
// main agent builds a fresh session each turn; its in-memory unlock set would
// otherwise reset, leaving the model able to see a skill-revealed tool name yet
// unable to call it. No-op when unlockSkill is nil (no deferred tools).
func seedUnlockFromHistory(msgs []llm.Message, unlockSkill func(string)) {
	if unlockSkill == nil {
		return
	}
	for _, m := range msgs {
		for _, b := range m.ToolUses() {
			if b.Name != "Skill" {
				continue
			}
			var in struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(b.Input, &in) == nil && in.Name != "" {
				unlockSkill(in.Name)
			}
		}
	}
}
