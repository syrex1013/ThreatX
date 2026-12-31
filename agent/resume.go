package agent

import (
	"encoding/json"
	"strconv"
)

// resumeOfKey marks an intent payload as the mechanical resume of an exhausted
// intent (resume_of = exhausted intent id, as a string). Its presence on any
// intent excludes that intent from future resume candidacy: each exhausted
// intent gets at most one free mechanical resume, ever; further retries are the
// planner's call.
const resumeOfKey = "resume_of"

// emitResumeIntents dispatches up to limit mechanical resumes for exhausted
// intents that produced at least one fact: a "Resume: <original summary>" intent
// anchored on the latest yielded fact, so a worker continues from the blackboard
// instead of the stalled direction waiting for the planner to notice (planner
// re-dispatch is LLM-round-gated, which historically left exhausted tails sitting
// for hours). Best-effort: churn/hypothesis/anchor rejections are skipped,
// not surfaced.
func (t *ToolSet) emitResumeIntents(limit int) int {
	if t.ts == nil || limit <= 0 {
		return 0
	}
	candidates, err := t.ts.ExhaustedResumableIntents(limit)
	if err != nil || len(candidates) == 0 {
		return 0
	}
	n := 0
	for _, c := range candidates {
		facts, ferr := t.ts.FactsYielded(c.ID)
		if ferr != nil || len(facts) == 0 {
			continue
		}
		latest := facts[len(facts)-1]
		it := intentItem{
			Summary:   "Resume: " + c.Summary,
			ParentIDs: []json.RawMessage{json.RawMessage(strconv.FormatInt(latest, 10))},
			Priority:  6,
			resumeOf:  c.ID,
		}
		if _, err := t.addOneIntent(it); err == nil {
			n++
		}
	}
	return n
}
