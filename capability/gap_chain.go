package capability

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// GapChain is a capability-gap chain that is exactly one capability short of
// closing an open goal (or a typed chain rule).
type GapChain struct {
	ID                  string   `json:"id"`
	GoalID              int64    `json:"goal_id,omitempty"`
	GoalText            string   `json:"goal_text,omitempty"`
	Rule                string   `json:"rule,omitempty"`
	MissingCapability   string   `json:"missing_capability"`
	MissingAction       string   `json:"missing_action"`
	PresentCapabilities []string `json:"present_capabilities,omitempty"`
	PresentIDs          []int64  `json:"present_ids,omitempty"`
	HeldCapabilities    []string `json:"held_capabilities,omitempty"`
	ClosedCapabilities  []string `json:"closed_capabilities,omitempty"`
	FailedAngles        []string `json:"failed_angles,omitempty"`
	BlockedBy           []string `json:"blocked_by,omitempty"`
	EVBoost             float64  `json:"ev_boost"`
	MissingCount        int      `json:"missing_count"`
	Impact              string   `json:"impact,omitempty"`
}

type goalInfo struct {
	ID   int64
	Text string
}

type capFact struct {
	NodeID      int64
	Status      string
	Holder      string
	Verb        string
	Object      string
	Verified    bool
	Evidence    string
	GoalID      int64
	CloseReason string
}

func parseCapFact(n *db.Node) (capFact, bool) {
	if n == nil || n.Kind != db.KindFact {
		return capFact{}, false
	}
	var p struct {
		Subtype     string `json:"subtype"`
		Status      string `json:"status"`
		Holder      string `json:"holder"`
		Verb        string `json:"verb"`
		Object      string `json:"object"`
		Verified    bool   `json:"verified"`
		Evidence    string `json:"evidence"`
		GoalID      int64  `json:"goal_id"`
		CloseReason string `json:"close_reason"`
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != db.FactSubtypeCapability {
		return capFact{}, false
	}
	return capFact{NodeID: n.ID, Status: p.Status, Holder: p.Holder, Verb: p.Verb, Object: p.Object, Verified: p.Verified, Evidence: p.Evidence, GoalID: p.GoalID, CloseReason: p.CloseReason}, true
}

func detectProfileClass(text string) string {
	low := strings.ToLower(text)
	// Prefer longer alias matches to avoid "id" matching inside words.
	type kv struct{ alias string }
	var aliases []kv
	for a := range Aliases {
		aliases = append(aliases, kv{a})
	}
	sort.Slice(aliases, func(i, j int) bool { return len(aliases[i].alias) > len(aliases[j].alias) })
	for _, a := range aliases {
		if strings.Contains(low, a.alias) {
			if _, ok := ProfileFor(a.alias); ok {
				return a.alias
			}
		}
	}
	for class := range Profiles {
		if strings.Contains(low, class) {
			return class
		}
	}
	return ""
}

// ComputeGapChains cross-references open goal requirements, held capabilities,
// confirmed facts/findings, closed capabilities and failed angles and returns
// chains that are one capability short of closing an open goal.
func ComputeGapChains(ctx context.Context, d *db.DB, explorationID int64) ([]GapChain, error) {
	if d == nil || explorationID <= 0 {
		return nil, nil
	}
	store := d.Exploration(explorationID)
	goals, _ := store.ListByKind(db.KindGoal, 200)
	var openGoals []goalInfo
	for _, g := range goals {
		if g == nil || g.State != "open" {
			continue
		}
		var p struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(g.Payload, &p)
		openGoals = append(openGoals, goalInfo{ID: g.ID, Text: strings.TrimSpace(p.Text)})
	}
	sort.Slice(openGoals, func(i, j int) bool { return openGoals[i].ID < openGoals[j].ID })
	if len(openGoals) == 0 {
		return nil, nil
	}
	var taskID int64
	_ = d.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL ORDER BY id LIMIT 1`, explorationID).Scan(&taskID)
	var failedAngles []db.FailedAngle
	if taskID > 0 {
		failedAngles, _ = d.Assets().ListFailedAngles(taskID, 100)
	}

	facts, _ := store.ListByKind(db.KindFact, 2000)
	findings, _ := store.ListByKind(db.KindFinding, 1000)

	var heldCaps, requiredCaps, closedCaps []capFact
	var components []Component
	for _, n := range facts {
		if n == nil {
			continue
		}
		if cf, ok := parseCapFact(n); ok {
			switch cf.Status {
			case "required":
				requiredCaps = append(requiredCaps, cf)
			case "closed":
				closedCaps = append(closedCaps, cf)
			default:
				if cf.Verified {
					heldCaps = append(heldCaps, cf)
				}
				components = append(components, Component{
					ID: cf.NodeID, Class: "capability", Summary: cf.Verb + " " + cf.Object,
					Provides: []Action{A(cf.Verb, cf.Object)},
				})
			}
			continue
		}
		var p struct {
			Summary string `json:"summary"`
			Class   string `json:"class"`
			Subtype string `json:"subtype"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if p.Subtype == db.FactSubtypeCapability {
			continue
		}
		class := strings.TrimSpace(p.Class)
		if class == "" {
			class = detectProfileClass(p.Summary)
		}
		if class != "" {
			if c, ok := ComponentFor(n.ID, class, p.Summary); ok {
				components = append(components, c)
			}
		}
	}
	for _, n := range findings {
		if n == nil || n.State == "dismissed" {
			continue
		}
		var p struct {
			Summary   string `json:"summary"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		class := strings.TrimSpace(p.VulnClass)
		if class == "" {
			class = detectProfileClass(p.Summary)
		}
		if class != "" {
			if c, ok := ComponentFor(n.ID, class, p.Summary); ok {
				components = append(components, c)
			}
		}
	}

	closedByAction := func(a Action) []string {
		var out []string
		for _, c := range closedCaps {
			if strings.EqualFold(c.Verb, a.Verb) && (strings.EqualFold(c.Object, a.Object) || c.Object == "*" || a.Object == "*") {
				out = append(out, fmt.Sprintf("closed capability %s:%s (%s)", c.Verb, c.Object, c.CloseReason))
			}
		}
		needle := strings.ToLower(a.Verb + " " + a.Object)
		for _, f := range failedAngles {
			txt := strings.ToLower(f.Angle + " " + f.Reason)
			if strings.Contains(txt, strings.ToLower(a.Verb)) || strings.Contains(txt, strings.ToLower(a.Object)) {
				out = append(out, "failed_angle: "+f.Angle+" — "+f.Reason)
			}
		}
		_ = needle
		return out
	}
	providesAction := func(a Action) []Component {
		var out []Component
		for _, c := range components {
			for _, have := range c.Provides {
				if satisfies(have, a) {
					out = append(out, c)
					break
				}
			}
		}
		return out
	}
	var chains []GapChain
	seen := map[string]bool{}
	addChain := func(gc GapChain) {
		if gc.MissingCount != 1 || gc.MissingCapability == "" {
			return
		}
		key := gc.MissingAction + "|" + fmt.Sprint(gc.GoalID) + "|" + gc.Rule
		if seen[key] {
			return
		}
		seen[key] = true
		chains = append(chains, gc)
	}

	// 1. Goal-required capabilities that are one missing capability away.
	for i, req := range requiredCaps {
		act := A(req.Verb, req.Object)
		present := providesAction(act)
		if len(present) > 0 {
			continue // already held/satisfied
		}
		goal := openGoals[0]
		for _, g := range openGoals {
			if req.GoalID > 0 && g.ID == req.GoalID {
				goal = g
				break
			}
		}
		blocked := closedByAction(act)
		gc := GapChain{
			ID:                fmt.Sprintf("req-%d-%d", goal.ID, i),
			GoalID:            goal.ID,
			GoalText:          goal.Text,
			MissingCapability: req.Verb + ":" + req.Object,
			MissingAction:     act.String(),
			MissingCount:      1,
			BlockedBy:         blocked,
			EVBoost:           1.5,
		}
		if len(blocked) > 0 {
			gc.EVBoost = 1.0
		}
		for _, h := range heldCaps {
			gc.HeldCapabilities = append(gc.HeldCapabilities, h.Verb+":"+h.Object)
		}
		for _, c := range closedCaps {
			gc.ClosedCapabilities = append(gc.ClosedCapabilities, c.Verb+":"+c.Object)
		}
		for _, f := range failedAngles {
			gc.FailedAngles = append(gc.FailedAngles, f.Angle)
		}
		addChain(gc)
	}

	// 2. Typed chain rules that are one capability short.
	_, gaps := Plan(components, 200)
	for i, gap := range gaps {
		if len(gap.Missing) != 1 {
			continue
		}
		missing := gap.Missing[0]
		if len(providesAction(missing)) > 0 {
			continue
		}
		goal := openGoals[0]
		blocked := closedByAction(missing)
		gc := GapChain{
			ID:                fmt.Sprintf("rule-%s-%d", gap.Rule.ID, i),
			GoalID:            goal.ID,
			GoalText:          goal.Text,
			Rule:              gap.Rule.ID,
			MissingCapability: missing.String(),
			MissingAction:     missing.String(),
			MissingCount:      1,
			Impact:            gap.Rule.Impact,
			BlockedBy:         blocked,
			EVBoost:           1.35,
		}
		if len(blocked) > 0 {
			gc.EVBoost = 1.0
		}
		for _, p := range gap.Present {
			gc.PresentIDs = append(gc.PresentIDs, p.ID)
			gc.PresentCapabilities = append(gc.PresentCapabilities, p.Class+":"+p.Summary)
		}
		for _, h := range heldCaps {
			gc.HeldCapabilities = append(gc.HeldCapabilities, h.Verb+":"+h.Object)
		}
		for _, f := range failedAngles {
			gc.FailedAngles = append(gc.FailedAngles, f.Angle)
		}
		addChain(gc)
	}
	sort.Slice(chains, func(i, j int) bool {
		if chains[i].EVBoost != chains[j].EVBoost {
			return chains[i].EVBoost > chains[j].EVBoost
		}
		return chains[i].ID < chains[j].ID
	})
	if len(chains) > 50 {
		chains = chains[:50]
	}
	return chains, nil
}
