package agent

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// constraintBlock renders this task's operation constraints (task_constraints) as a
// high-priority block appended to the planner/worker system prompt. allow/deny are
// grouped; empty string when there are no constraints (or ts is nil). The framing
// deliberately puts these ABOVE the exploration/expansion heuristics so a declared
// boundary wins the tug-of-war against "chase another entry surface".
func constraintBlock(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	rows, err := ts.ListConstraints()
	if err != nil || len(rows) == 0 {
		return ""
	}
	var allow, deny []string
	for _, c := range rows {
		text := strings.TrimSpace(c.Text)
		if text == "" {
			continue
		}
		if c.Kind == "allow" {
			allow = append(allow, "- "+text)
		} else {
			deny = append(deny, "- "+text)
		}
	}
	if len(allow) == 0 && len(deny) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Operation constraints (highest priority, above every exploration/expansion heuristic below; before generating any intent or executing any action you must first self-check for violations — if it violates a constraint, do not proceed)]:")
	if len(allow) > 0 {
		b.WriteString("\nAllowed operations:\n")
		b.WriteString(strings.Join(allow, "\n"))
	}
	if len(deny) > 0 {
		b.WriteString("\nForbidden operations:\n")
		b.WriteString(strings.Join(deny, "\n"))
	}
	b.WriteString("\n(Discovering a new target/port/host outside the constraints does not grant authorization: unless it falls within the allowed range above, record it as an out-of-scope fact and skip it — do not spawn intents or execute actions for it.)")
	return b.String()
}

// engagementBlock renders the task's engagement context (name + HackerOne
// username) for the planner/worker system prompt. Empty when the task has
// no engagement. The username drives program test-account naming
// ("HackerOne <username>"); scope assets and distilled program rules ride
// the asset inventory and operation constraints, not this block.
func engagementBlock(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	e, err := ts.Engagement()
	if err != nil || e == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Engagement context]: this task belongs to engagement \"")
	b.WriteString(e.Name)
	b.WriteString("\"")
	if u := strings.TrimSpace(e.HackerOneUsername); u != "" {
		b.WriteString(". HackerOne username: " + u + " — when a program requires researcher test accounts named \"HackerOne <username>\", use exactly \"HackerOne " + u + "\"")
	}
	b.WriteString(". Program scope and guidelines for this engagement are imported as assets and operation constraints; test only listed in-scope assets.")
	return b.String()
}
