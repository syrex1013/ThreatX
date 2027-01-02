package agent

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/memory"
)

// memorySearchTool is hybrid recall over the task's durable memory plus its
// exploration nodes and activity: full-text (tsvector), fuzzy (pg_trgm) and,
// when embeddings are available, vector hits fused with RRF. It complements
// list_facts (keyword ILIKE paging) with ranked semantic-ish retrieval — use
// it before re-probing an angle or when you need "what do we already know
// about X".
func (t *ToolSet) memorySearchTool() actool.CoreTool {
	return t.readExpTool("memory_search",
		"Hybrid memory recall for this task: ranked search over stored memories, exploration facts/findings/hints/digests and prior activity using full-text + fuzzy (+vector when available) ranking fused together. Also searches semantic memory shared with this task's approved company scope. Use it to check what is already known before repeating work — e.g. 'dead subdomain', 'login bypass', 'API auth'. Returns ranked hits with source (memory/node/activity), kind, snippet and score. Hits tagged dead_end are already-tried work. For paging raw facts use list_facts; for one node's full text use node_detail(id).",
		obj(map[string]any{
			"query": str("what to recall, e.g. 'subdomain takeover candidates' or 'tested /admin endpoints'"),
			"q":     str("alias for query"),
			"limit": intp("max hits, default 10, max 50"),
			"kinds": map[string]any{"type": "array", "items": map[string]any{"type": "string"},
				"description": "optional filter: memory kinds (episodic/semantic) or categories (fact, dead_end, credential_shape, ...)"},
			"memory_only": map[string]any{"type": "boolean",
				"description": "when true, search only stored memories (skip graph nodes and activity) — faster"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query      string   `json:"query"`
				Q          string   `json:"q"`
				Limit      int      `json:"limit"`
				Kinds      []string `json:"kinds"`
				MemoryOnly bool     `json:"memory_only"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			a.Query = strings.TrimSpace(a.Query)
			if a.Query == "" {
				a.Query = strings.TrimSpace(a.Q)
			}
			if a.Query == "" {
				return actool.Errorf("query is required"), nil
			}
			mem := memory.New(t.ts.DB()).Scope(t.ts.ID())
			companies, _ := t.ts.DB().TaskCompaniesForExploration(ctx, t.ts.ID())
			hits, err := mem.Recall(ctx, memory.RecallQuery{
				Text: a.Query, Limit: a.Limit, Kinds: a.Kinds, MemoryOnly: a.MemoryOnly, CompanyIDs: companies,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"hits": hits, "count": len(hits)})
		})
}

// memoryRememberTool writes durable memory: short-lived episodic notes
// (ttl_hours) or deduplicated semantic knowledge. Re-recording the same
// content refreshes it instead of duplicating; corrections should reference
// the hit id via supersedes_id.
func (t *ToolSet) memoryRememberTool() actool.CoreTool {
	return t.writeExpTool("memory_remember",
		"Store durable reusable operational knowledge so later workers/planner do not re-derive it: working bypasses, credential shapes, auth quirks, target architecture notes, tested-surface summaries. kind=episodic for short-lived run context (set ttl_hours); kind=semantic for durable knowledge. Semantic entries are also shared with this task's approved company scope so sibling and later tasks can reuse them. Repeating identical content deduplicates. Division of labor: record_fact = positive graph evidence / verified observations anchoring downstream intents or goals; memory_remember = cross-cutting operational knowledge; failed_angles = dead ends / negative results future workers must not re-test without new evidence.",
		obj(map[string]any{
			"kind":            str("episodic (TTL'd run context) or semantic (durable knowledge), default semantic"),
			"category":        str("free-form tag, e.g. dead_end, bypass, credential_shape, endpoint, note"),
			"title":           str("short label"),
			"content":         str("the memory text — what was learned and why it matters"),
			"ttl_hours":       intp("optional TTL in hours for episodic entries (e.g. 24); 0/omitted = never expires"),
			"supersedes_id":   intp("optional memory_entries id this corrects/replaces"),
			"scope":           str("task|engagement|company|global (default task); company/global requires verified/traffic_bound/operator provenance or backing traffic_ref/finding"),
			"entity_type":     str("endpoint|auth_quirk|dead_end|credential_shape|tech_stack|state_flow|note"),
			"host":            str("target host for typed identity/conflict detection"),
			"entity_key":      str("canonical entity key for conflict detection"),
			"structured_data": map[string]any{"type": "object", "description": "structured payload"},
			"provenance":      str("verified_tool|traffic_bound|operator|unverified_model (default verified_tool)"),
			"traffic_ref":     str("verified traffic_ref backing this entry (required for unverified promotion)"),
			"confidence":      map[string]any{"type": "number", "description": "0..1 confidence (default 0.5)"},
		}, "content"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind           string         `json:"kind"`
				Category       string         `json:"category"`
				Title          string         `json:"title"`
				Content        string         `json:"content"`
				TTLHours       int            `json:"ttl_hours"`
				SupersedesID   int64          `json:"supersedes_id"`
				Scope          string         `json:"scope"`
				EntityType     string         `json:"entity_type"`
				Host           string         `json:"host"`
				EntityKey      string         `json:"entity_key"`
				StructuredData map[string]any `json:"structured_data"`
				Provenance     string         `json:"provenance"`
				TrafficRef     string         `json:"traffic_ref"`
				Confidence     float64        `json:"confidence"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			kind := strings.TrimSpace(a.Kind)
			if kind == "" {
				kind = memory.KindSemantic
			}
			var ttl time.Duration
			if a.TTLHours > 0 {
				ttl = time.Duration(a.TTLHours) * time.Hour
			}
			scope := strings.ToLower(strings.TrimSpace(a.Scope))
			if scope == "" {
				scope = memory.ScopeTask
			}
			provenance := strings.TrimSpace(a.Provenance)
			if provenance == "" {
				provenance = memory.ProvenanceVerifiedTool
			}
			entry := memory.Entry{
				Kind: kind, Category: a.Category, Title: a.Title, Content: a.Content, TTL: ttl,
				Scope: scope, EntityType: a.EntityType, Host: a.Host, EntityKey: a.EntityKey,
				StructuredData: a.StructuredData, Provenance: provenance, TrafficRef: a.TrafficRef,
				Confidence: a.Confidence,
			}
			if (scope == memory.ScopeCompany || scope == memory.ScopeGlobal) && !memory.CanPromoteToScope(entry, scope) {
				return actool.Errorf("memory promotion to " + scope + " scope blocked by anti-poisoning gate: unverified_model or raw unverified target HTTP text requires a verified traffic_ref/finding or operator approval"), nil
			}
			mem := memory.New(t.ts.DB()).Scope(t.ts.ID())
			var old memory.Entry
			if a.SupersedesID > 0 {
				old, _ = mem.Entry(ctx, a.SupersedesID)
			}
			var id int64
			var err error
			var inserted bool
			if a.SupersedesID > 0 {
				id, err = mem.Supersede(ctx, a.SupersedesID, entry)
				inserted = true
			} else {
				id, inserted, err = mem.Remember(ctx, entry)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.SupersedesID > 0 {
				supersedeCompanySemantic(ctx, t.ts.DB(), t.ts.ID(), old, entry)
			} else {
				rememberCompanySemantic(ctx, t.ts.DB(), t.ts.ID(), entry)
			}
			return jsonResult(map[string]any{"id": id, "deduplicated": !inserted})
		})
}
