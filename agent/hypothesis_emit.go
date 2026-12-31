package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// emitHypothesisIntents dispatches intents for open hypotheses that have no
// linked open/running intent (by hypothesis_id).
func (t *ToolSet) emitHypothesisIntents(limit int) int {
	if t.ts == nil || limit <= 0 {
		return 0
	}
	claimed := map[int64]bool{}
	intents, err := t.ts.ListByKind(db.KindIntent, 400)
	if err != nil {
		return 0
	}
	for _, in := range intents {
		if in.State != "open" && in.State != "running" && in.State != "paused" {
			continue
		}
		var p map[string]any
		if json.Unmarshal(in.Payload, &p) != nil {
			continue
		}
		if raw, ok := p["hypothesis_id"]; ok {
			if id := int64FromAny(raw); id > 0 {
				claimed[id] = true
			}
		}
	}
	open, _ := t.hypothesisOverview()
	if len(open) == 0 {
		return 0
	}
	n := 0
	for _, h := range open {
		if n >= limit {
			break
		}
		id := int64FromAny(h["id"])
		if id <= 0 || claimed[id] {
			continue
		}
		text, _ := h["hypothesis"].(string)
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		dir, _ := h["direction"].(string)
		summary := "Test open hypothesis: " + truncOutput(text, 200)
		if d := strings.TrimSpace(dir); d != "" {
			summary = "Test hypothesis (" + truncOutput(d, 120) + "): " + truncOutput(text, 160)
		}
		it := intentItem{
			Summary:      summary,
			Priority:     7,
			HypothesisID: json.RawMessage(fmt.Sprintf("%d", id)),
		}
		if _, err := t.addOneIntent(it); err == nil {
			n++
			claimed[id] = true
		}
	}
	return n
}

func int64FromAny(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case json.Number:
		n, _ := x.Int64()
		return n
	case string:
		var n int64
		fmt.Sscanf(strings.TrimSpace(x), "%d", &n)
		return n
	default:
		return 0
	}
}
