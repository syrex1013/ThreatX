// Package memory is the Postgres-native agent memory layer: a deduplicated
// episodic/semantic store plus hybrid recall (full-text tsvector, trigram
// fuzzy match, optional pgvector embeddings) fused with Reciprocal Rank
// Fusion over the exploration graph nodes and activity log.
//
// It degrades gracefully: when the pgvector extension or an embedding is
// absent, recall simply runs the lexical and fuzzy channels.
package memory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pgvector/pgvector-go"
	"github.com/syrex1013/ThreatX/db"
)

// Kinds of stored memory.
const (
	KindEpisodic = "episodic" // short-term run context; usually carries a TTL
	KindSemantic = "semantic" // deduplicated confirmed knowledge; no TTL by default
)

// Sources a recall hit can come from.
const (
	SourceMemory   = "memory"
	SourceNode     = "node"
	SourceActivity = "activity"
)

// rrfK is the Reciprocal Rank Fusion constant (Cormack et al. suggest 60).
const rrfK = 60

// channelLimit is how many rows each retrieval channel contributes before
// fusion; the fused result is then cut to the caller's limit.
const channelLimit = 30

// Store is bound to the application database; Scope binds it to one
// exploration so every query stays tenant-safe.
type Store struct {
	db *db.DB

	vecOnce sync.Once
	vecOK   bool
}

// New returns a Store over d.
func New(d *db.DB) *Store { return &Store{db: d} }

var errNoDB = errors.New("memory: no database")

// Scope returns a handle bound to one exploration id.
func (s *Store) Scope(explorationID int64) *Memory {
	return &Memory{st: s, expID: explorationID}
}

// Memory is the exploration-scoped handle used by agents and tools.
type Memory struct {
	st    *Store
	expID int64
}

// Entry is one memory write. Kind must be KindEpisodic or KindSemantic;
// Category is a free-form tag ("fact", "dead_end", "credential_shape", ...).
// TTL > 0 sets expires_at = now()+TTL (typical for episodic entries).
// Embedding is optional: stored only when the pgvector extension exists.
type Entry struct {
	Kind             string
	Category         string
	Title            string
	Content          string
	SourceNodeID     int64
	SourceActivityID int64
	Metadata         map[string]any
	TTL              time.Duration
	Embedding        []float32
	// Typed semantic memory governance fields (additive, backwards-compatible).
	Scope          string // task | engagement | company | global
	EntityType     string // endpoint | auth_quirk | dead_end | credential_shape | tech_stack | state_flow | note
	Host           string
	EntityKey      string // canonical key for conflict detection
	StructuredData map[string]any
	Provenance     string // verified_tool | traffic_bound | operator | unverified_model
	TrafficRef     string
	Confidence     float64
}

// Hit is one fused recall result.
type Hit struct {
	Source         string    `json:"source"` // memory | node | activity
	ID             int64     `json:"id"`
	Kind           string    `json:"kind"`     // memory kind / node kind / activity kind
	Category       string    `json:"category"` // memory category (nodes: payload summary)
	State          string    `json:"state,omitempty"`
	Title          string    `json:"title,omitempty"`
	Snippet        string    `json:"snippet"`
	Score          float64   `json:"score"` // fused RRF score
	Refs           int       `json:"refs,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	Confidence     float64   `json:"confidence,omitempty"`
	Provenance     string    `json:"provenance,omitempty"`
	Scope          string    `json:"scope,omitempty"`
	EntityType     string    `json:"entity_type,omitempty"`
	ConflictStatus string    `json:"conflict_status,omitempty"`
	TrafficRef     string    `json:"traffic_ref,omitempty"`
	LastRecalledAt time.Time `json:"last_recalled_at,omitempty"`
}

// RecallQuery parameterizes Recall.
type RecallQuery struct {
	Text       string
	Limit      int // default 10, max 50
	Kinds      []string
	Embedding  []float32 // optional; used only when pgvector is present
	MemoryOnly bool      // skip node/activity channels (entry table only)
	// CompanyIDs widens the memory channels to also include company-scoped
	// memories (cross-task): each company contributes its own FTS/trigram
	// channel, fused with the rest.
	CompanyIDs []int64
}

// hash normalizes content before hashing so trivial whitespace/case variants
// dedup to the same row.
func hash(s string) string {
	norm := strings.ToLower(strings.Join(strings.Fields(s), " "))
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// Typed memory scopes, entity types and provenance levels.
const (
	ScopeTask       = "task"
	ScopeEngagement = "engagement"
	ScopeCompany    = "company"
	ScopeGlobal     = "global"

	ProvenanceOperator        = "operator"
	ProvenanceTrafficBound    = "traffic_bound"
	ProvenanceVerifiedTool    = "verified_tool"
	ProvenanceUnverifiedModel = "unverified_model"

	ConflictNone          = "none"
	ConflictPendingReview = "pending_review"
	ConflictResolved      = "resolved"
)

var validScopes = map[string]bool{ScopeTask: true, ScopeEngagement: true, ScopeCompany: true, ScopeGlobal: true}
var validEntityTypes = map[string]bool{
	"endpoint": true, "auth_quirk": true, "dead_end": true, "credential_shape": true,
	"tech_stack": true, "state_flow": true, "note": true,
}

func normalizeProvenance(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case ProvenanceOperator:
		return ProvenanceOperator
	case ProvenanceTrafficBound:
		return ProvenanceTrafficBound
	case ProvenanceVerifiedTool, "verified", "tool":
		return ProvenanceVerifiedTool
	case ProvenanceUnverifiedModel, "unverified", "model":
		return ProvenanceUnverifiedModel
	case "":
		return ProvenanceVerifiedTool
	default:
		return ProvenanceUnverifiedModel
	}
}

func provenanceWeight(p string) int {
	switch normalizeProvenance(p) {
	case ProvenanceOperator:
		return 4
	case ProvenanceTrafficBound:
		return 3
	case ProvenanceVerifiedTool:
		return 2
	default:
		return 1
	}
}

var rawHTTPResponseRe = *regexp.MustCompile(`(?m)^HTTP/\d(?:\.\d)?\s+\d{3}|^HTTP/2\s+\d{3}`)

func looksLikeRawHTTPResponse(s string) bool {
	if rawHTTPResponseRe.MatchString(strings.TrimSpace(s)) {
		return true
	}
	low := strings.ToLower(s)
	return strings.Contains(low, "<html") && (strings.Contains(low, "content-type:") || strings.Contains(low, "<body"))
}

// CanPromoteToScope is the anti-poisoning gate for promoting an entry into the
// company or global shared scopes. Unverified model output and raw unverified
// target HTTP response text are blocked unless backed by a verified traffic_ref
// / verified finding or explicit operator approval.
func CanPromoteToScope(e Entry, targetScope string) bool {
	targetScope = strings.ToLower(strings.TrimSpace(targetScope))
	if targetScope != ScopeCompany && targetScope != ScopeGlobal {
		return true
	}
	meta := e.Metadata
	operatorApproved := false
	verifiedFinding := false
	if meta != nil {
		if v, ok := meta["operator_approved"].(bool); ok && v {
			operatorApproved = true
		}
		if v, ok := meta["verified_finding"].(bool); ok && v {
			verifiedFinding = true
		}
	}
	backed := strings.TrimSpace(e.TrafficRef) != "" || verifiedFinding || e.SourceNodeID > 0 && verifiedFinding
	prov := normalizeProvenance(e.Provenance)
	if prov == ProvenanceUnverifiedModel || looksLikeRawHTTPResponse(e.Content) {
		return backed || operatorApproved
	}
	return true
}

func validScope(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ScopeTask
	}
	if !validScopes[s] {
		return ScopeTask
	}
	return s
}

func entityTypeOrDefault(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if validEntityTypes[s] {
		return s
	}
	return "note"
}

func nullID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// hasVector reports whether memory_entries.embedding exists (pgvector was
// available at migration time). Result is cached per Store.
func (s *Store) hasVector(ctx context.Context) bool {
	s.vecOnce.Do(func() {
		var ok bool
		err := s.db.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_name='memory_entries' AND column_name='embedding'
)`).Scan(&ok)
		s.vecOK = err == nil && ok
	})
	return s.vecOK
}

// Remember inserts e, deduplicating on (exploration, category, content_hash):
// a repeat observation refreshes refs/last_seen instead of duplicating.
// Returns the row id and whether this was a new row.
func (m *Memory) Remember(ctx context.Context, e Entry) (int64, bool, error) {
	if m.st == nil || m.st.db == nil {
		return 0, false, errNoDB
	}
	content := strings.TrimSpace(e.Content)
	if content == "" {
		return 0, false, errors.New("memory: content is required")
	}
	kind := orDefault(e.Kind, KindSemantic)
	if kind != KindEpisodic && kind != KindSemantic {
		return 0, false, fmt.Errorf("memory: invalid kind %q", kind)
	}
	scope := validScope(e.Scope)
	if e.Scope != "" && strings.ToLower(strings.TrimSpace(e.Scope)) != scope {
		// unknown scope falls back to task for compatibility
	}
	if (scope == ScopeCompany || scope == ScopeGlobal) && !CanPromoteToScope(e, scope) {
		return 0, false, fmt.Errorf("memory: promotion to %s scope blocked by anti-poisoning gate (unverified content requires verified traffic_ref/finding or operator approval)", scope)
	}
	provenance := normalizeProvenance(e.Provenance)
	entityType := entityTypeOrDefault(e.EntityType)
	host := strings.ToLower(strings.TrimSpace(e.Host))
	entityKey := strings.TrimSpace(e.EntityKey)
	if entityKey == "" && host != "" {
		entityKey = host + "|" + entityType
	}
	confidence := e.Confidence
	if confidence <= 0 {
		confidence = 0.5
	}
	if confidence > 1 {
		confidence = 1
	}
	meta := []byte("{}")
	if e.Metadata != nil {
		var err error
		if meta, err = json.Marshal(e.Metadata); err != nil {
			return 0, false, err
		}
	}
	structured := []byte("{}")
	if e.StructuredData != nil {
		if b, err := json.Marshal(e.StructuredData); err == nil {
			structured = b
		}
	}
	var expires any
	if e.TTL != 0 {
		expires = time.Now().Add(e.TTL)
	}
	contentHash := hash(content)
	// Conflict detection against active rows with the same typed identity but
	// different content hash.
	conflictStatus := ConflictNone
	var supersedesID int64
	if entityKey != "" {
		var oldID int64
		var oldProv string
		var oldAt time.Time
		err := m.st.db.QueryRowContext(ctx, `
SELECT id, provenance, COALESCE(last_seen_at, created_at)
FROM memory_entries
WHERE exploration_id=$1 AND status='active' AND scope=$2 AND host=$3 AND entity_type=$4 AND entity_key=$5 AND content_hash<>$6
ORDER BY id DESC LIMIT 1`, m.expID, scope, host, entityType, entityKey, contentHash).Scan(&oldID, &oldProv, &oldAt)
		if err == nil {
			now := time.Now()
			newW, oldW := provenanceWeight(provenance), provenanceWeight(oldProv)
			// Equal provenance weight uses the newer timestamp (incoming write is
			// newer unless its TTL/created marker is explicitly older; we also
			// accept an existing row created after a future marker).
			if newW > oldW || (newW == oldW && !now.Before(oldAt)) {
				if _, uerr := m.st.db.ExecContext(ctx, `UPDATE memory_entries SET status='superseded' WHERE id=$1 AND status='active'`, oldID); uerr == nil {
					supersedesID = oldID
					conflictStatus = ConflictResolved
				} else {
					return 0, false, uerr
				}
			} else {
				conflictStatus = ConflictPendingReview
			}
		} else if err != sql.ErrNoRows {
			return 0, false, err
		}
	}
	var emb any
	if len(e.Embedding) > 0 && m.st.hasVector(ctx) {
		emb = pgvector.NewVector(e.Embedding)
	}
	withVec := m.st.hasVector(ctx)
	args := []any{m.expID, kind, orDefault(e.Category, "note"), e.Title, content, contentHash,
		nullID(e.SourceNodeID), nullID(e.SourceActivityID), meta, expires,
		scope, entityType, host, entityKey, structured, provenance, strings.TrimSpace(e.TrafficRef),
		confidence, conflictStatus, nullID(supersedesID)}
	if withVec {
		args = append(args, emb)
	}
	var id int64
	var inserted bool
	err := m.st.db.QueryRowContext(ctx, rememberSQL(withVec), args...).Scan(&id, &inserted)
	if err != nil {
		return 0, false, err
	}
	return id, inserted, nil
}

// ContentByTitle returns the newest active memory content with this exact
// category and title. Empty string means no row. Used for deterministic
// checkpoint reload where recall snippets would truncate the payload.
func (m *Memory) ContentByTitle(ctx context.Context, category, title string) (string, error) {
	if m.st == nil || m.st.db == nil {
		return "", errNoDB
	}
	category = strings.TrimSpace(category)
	title = strings.TrimSpace(title)
	if category == "" || title == "" {
		return "", nil
	}
	var content string
	err := m.st.db.QueryRowContext(ctx, `
SELECT content FROM memory_entries
WHERE exploration_id=$1 AND category=$2 AND title=$3 AND status='active'
  AND (expires_at IS NULL OR expires_at > now())
ORDER BY id DESC LIMIT 1`, m.expID, category, title).Scan(&content)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return content, err
}

// Supersede marks oldID superseded and inserts e as its replacement, linked
// via supersedes_id. Use when a fact is corrected rather than repeated.
func (m *Memory) Supersede(ctx context.Context, oldID int64, e Entry) (int64, error) {
	if m.st == nil || m.st.db == nil {
		return 0, errNoDB
	}
	content := strings.TrimSpace(e.Content)
	if content == "" {
		return 0, errors.New("memory: content is required")
	}
	kind := orDefault(e.Kind, KindSemantic)
	if kind != KindEpisodic && kind != KindSemantic {
		return 0, fmt.Errorf("memory: invalid kind %q", kind)
	}
	scope := validScope(e.Scope)
	if (scope == ScopeCompany || scope == ScopeGlobal) && !CanPromoteToScope(e, scope) {
		return 0, fmt.Errorf("memory: promotion to %s scope blocked by anti-poisoning gate", scope)
	}
	provenance := normalizeProvenance(e.Provenance)
	entityType := entityTypeOrDefault(e.EntityType)
	host := strings.ToLower(strings.TrimSpace(e.Host))
	entityKey := strings.TrimSpace(e.EntityKey)
	if entityKey == "" && host != "" {
		entityKey = host + "|" + entityType
	}
	confidence := e.Confidence
	if confidence <= 0 {
		confidence = 0.5
	}
	if confidence > 1 {
		confidence = 1
	}
	meta := []byte("{}")
	if e.Metadata != nil {
		meta, _ = json.Marshal(e.Metadata)
	}
	structured := []byte("{}")
	if e.StructuredData != nil {
		if b, err := json.Marshal(e.StructuredData); err == nil {
			structured = b
		}
	}
	var expires any
	if e.TTL != 0 {
		expires = time.Now().Add(e.TTL)
	}
	var emb any
	withVec := m.st.hasVector(ctx)
	if len(e.Embedding) > 0 && withVec {
		emb = pgvector.NewVector(e.Embedding)
	}
	tx, err := m.st.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if oldID > 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE memory_entries SET status='superseded' WHERE id=$1 AND exploration_id=$2 AND status='active'`,
			oldID, m.expID); err != nil {
			return 0, err
		}
	}
	args := []any{m.expID, kind, orDefault(e.Category, "note"), e.Title, content, hash(content),
		nullID(e.SourceNodeID), nullID(e.SourceActivityID), meta, expires,
		scope, entityType, host, entityKey, structured, provenance, strings.TrimSpace(e.TrafficRef),
		confidence, ConflictResolved, nullID(oldID)}
	if withVec {
		args = append(args, emb)
	}
	var id int64
	err = tx.QueryRowContext(ctx, supersedeSQL(withVec), args...).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// Entry loads one exploration-scoped memory row by id. Used when a correction
// must also retire the matching company-scoped copy.
func (m *Memory) Entry(ctx context.Context, id int64) (Entry, error) {
	if m.st == nil || m.st.db == nil {
		return Entry{}, errNoDB
	}
	if id <= 0 {
		return Entry{}, errors.New("memory: id is required")
	}
	var e Entry
	err := m.st.db.QueryRowContext(ctx, `
SELECT kind, category, title, content, scope, entity_type, host, entity_key, provenance, traffic_ref, confidence
FROM memory_entries
WHERE id=$1 AND exploration_id=$2`, id, m.expID).Scan(&e.Kind, &e.Category, &e.Title, &e.Content,
		&e.Scope, &e.EntityType, &e.Host, &e.EntityKey, &e.Provenance, &e.TrafficRef, &e.Confidence)
	if err != nil {
		return Entry{}, err
	}
	return e, nil
}

// rememberSQL / supersedeSQL pick the column list matching whether the
// pgvector embedding column exists — deployments without the extension must
// not name it at all.
func rememberSQL(withVec bool) string {
	embCol, embArg, embUpdate := "", "", ""
	if withVec {
		embCol, embArg, embUpdate = ", embedding", ", $21", ",\n    embedding = COALESCE(EXCLUDED.embedding, memory_entries.embedding)"
	}
	return `
INSERT INTO memory_entries
    (exploration_id, kind, category, title, content, content_hash,
     source_node_id, source_activity_id, metadata, expires_at,
     scope, entity_type, host, entity_key, structured_data, provenance,
     traffic_ref, confidence, conflict_status, supersedes_id` + embCol + `)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20` + embArg + `)
ON CONFLICT (exploration_id, category, content_hash) DO UPDATE SET
    refs = memory_entries.refs + 1,
    last_seen_at = now(),
    kind = EXCLUDED.kind,
    title = EXCLUDED.title,
    metadata = EXCLUDED.metadata,
    expires_at = COALESCE(EXCLUDED.expires_at, memory_entries.expires_at),
    scope = EXCLUDED.scope,
    entity_type = EXCLUDED.entity_type,
    host = EXCLUDED.host,
    entity_key = EXCLUDED.entity_key,
    structured_data = EXCLUDED.structured_data,
    provenance = EXCLUDED.provenance,
    traffic_ref = COALESCE(NULLIF(EXCLUDED.traffic_ref,''), memory_entries.traffic_ref),
    confidence = GREATEST(memory_entries.confidence, EXCLUDED.confidence),
    conflict_status = EXCLUDED.conflict_status,
    supersedes_id = COALESCE(EXCLUDED.supersedes_id, memory_entries.supersedes_id)` + embUpdate + `
RETURNING id, (xmax = 0)`
}

func supersedeSQL(withVec bool) string {
	if withVec {
		return `
INSERT INTO memory_entries
    (exploration_id, kind, category, title, content, content_hash,
     source_node_id, source_activity_id, metadata, expires_at,
     scope, entity_type, host, entity_key, structured_data, provenance,
     traffic_ref, confidence, conflict_status, supersedes_id, embedding)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21) RETURNING id`
	}
	return `
INSERT INTO memory_entries
    (exploration_id, kind, category, title, content, content_hash,
     source_node_id, source_activity_id, metadata, expires_at,
     scope, entity_type, host, entity_key, structured_data, provenance,
     traffic_ref, confidence, conflict_status, supersedes_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20) RETURNING id`
}

// List returns recent active entries, newest first — for prompt context and
// debugging. Expired rows are excluded.
func (m *Memory) List(ctx context.Context, limit int) ([]Hit, error) {
	if m.st == nil || m.st.db == nil {
		return nil, errNoDB
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := m.st.db.QueryContext(ctx, `
SELECT id, kind, category, title, left(content, 300), refs, created_at, confidence, provenance, COALESCE(last_recalled_at, created_at), scope, entity_type, conflict_status, COALESCE(traffic_ref,'')
FROM memory_entries
WHERE exploration_id=$1 AND status='active'
  AND (expires_at IS NULL OR expires_at > now())
ORDER BY last_seen_at DESC LIMIT $2`, m.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMemoryRows(rows, SourceMemory)
}

// nodeTextExpr is the tsvector expression backing idx_expnodes_fts_memory.
// Keep in sync with db/migrations/0038_memory_search.sql.
const nodeTextExpr = `to_tsvector('english',
    coalesce(payload->>'summary', '') || ' ' ||
    coalesce(payload->>'detail', '') || ' ' ||
    coalesce(payload->>'body', '') || ' ' ||
    coalesce(payload->>'description', '') || ' ' ||
    coalesce(payload->>'checkpoint', '') || ' ' ||
    coalesce(payload->>'evidence', '') || ' ' ||
    coalesce(payload->>'text', ''))`

// nodeTrgmExpr mirrors idx_expnodes_trgm_memory.
const nodeTrgmExpr = `(coalesce(payload->>'summary', '') || ' ' || coalesce(payload->>'detail', ''))`

// actTextExpr mirrors idx_activity_fts_memory.
const actTextExpr = `to_tsvector('english', coalesce(summary, '') || ' ' || coalesce(detail, ''))`

// actTrgmExpr mirrors idx_activity_trgm_memory.
const actTrgmExpr = `(coalesce(summary, '') || ' ' || coalesce(detail, ''))`

// kindFilter builds a SQL fragment restricting memory_entries by kind or
// category; kinds entries may be memory kinds ("episodic"/"semantic") or
// category names — the OR covers both. $n is reused for both comparisons.
func kindFilter(kinds []string, n int) (string, []any) {
	if len(kinds) == 0 {
		return "", nil
	}
	return fmt.Sprintf(" AND (kind = ANY($%d::text[]) OR category = ANY($%d::text[]))", n, n), []any{kinds}
}

// Recall runs hybrid search and fuses the channels with RRF. Channels:
// memory FTS + trigram (+ vector when an embedding is supplied and pgvector
// exists), exploration-node FTS + trigram, and activity FTS + trigram.
// node/activity channels are skipped when q.MemoryOnly.
func (m *Memory) Recall(ctx context.Context, q RecallQuery) ([]Hit, error) {
	if m.st == nil || m.st.db == nil {
		return nil, errNoDB
	}
	text := strings.TrimSpace(q.Text)
	if text == "" {
		return nil, errors.New("memory: query text is required")
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}

	type result struct {
		hits []Hit
		err  error
	}
	results := make(chan result, 6)
	var wg sync.WaitGroup
	run := func(fn func() ([]Hit, error)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hs, err := fn()
			results <- result{hs, err}
		}()
	}

	run(func() ([]Hit, error) { return m.recallMemoryFTS(ctx, text, q.Kinds, channelLimit) })
	run(func() ([]Hit, error) { return m.recallMemoryTrgm(ctx, text, q.Kinds, channelLimit) })
	for _, cid := range q.CompanyIDs {
		if cid <= 0 {
			continue
		}
		cid := cid
		run(func() ([]Hit, error) {
			return m.st.Company(cid).Recall(ctx, RecallQuery{Text: text, Limit: channelLimit, Kinds: q.Kinds})
		})
	}
	if len(q.Embedding) > 0 {
		run(func() ([]Hit, error) { return m.recallMemoryVector(ctx, q.Embedding, q.Kinds, channelLimit) })
	}
	if !q.MemoryOnly {
		run(func() ([]Hit, error) { return m.recallNodeFTS(ctx, text, channelLimit) })
		run(func() ([]Hit, error) { return m.recallNodeTrgm(ctx, text, channelLimit) })
		run(func() ([]Hit, error) { return m.recallActivity(ctx, text, channelLimit) })
	}
	wg.Wait()
	close(results)

	// Fuse: score(hit) = Σ_channels 1/(rrfK + rank). The same (source,id)
	// appearing in several channels merges, keeping the best snippet fields.
	type key struct {
		src string
		id  int64
	}
	fused := map[key]*Hit{}
	var recalledMemoryIDs []int64
	for r := range results {
		if r.err != nil {
			continue // a missing index/extension degrades one channel, not recall
		}
		for i, h := range r.hits {
			k := key{h.Source, h.ID}
			cur, ok := fused[k]
			if !ok {
				cp := h
				cur = &cp
				fused[k] = cur
			}
			cur.Score += memoryHitDecayFactor(h) / float64(rrfK+i+1)
			if cur.Snippet == "" {
				cur.Snippet = h.Snippet
			}
			if cur.Title == "" {
				cur.Title = h.Title
			}
		}
	}
	out := make([]Hit, 0, len(fused))
	for _, h := range fused {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	for _, h := range out {
		if h.Source == SourceMemory && h.ID > 0 {
			recalledMemoryIDs = append(recalledMemoryIDs, h.ID)
		}
	}
	m.st.recordRecallHits(m.expID, recalledMemoryIDs)
	return out, nil
}

// memoryHitDecayFactor applies confidence decay to stale unverified_model
// memory hits during RRF fusion. Verified/operator/traffic-bound entries never
// decay below the floor.
func memoryHitDecayFactor(h Hit) float64 {
	if h.Source != SourceMemory || normalizeProvenance(h.Provenance) != ProvenanceUnverifiedModel {
		return 1.0
	}
	floor := 0.15
	ref := h.LastRecalledAt
	if ref.IsZero() {
		ref = h.CreatedAt
	}
	ageDays := 0.0
	if !ref.IsZero() {
		if d := time.Since(ref).Hours() / 24.0; d > 0 {
			ageDays = d
		}
	}
	conf := h.Confidence
	if conf <= 0 {
		conf = 0.5
	}
	factor := conf * math.Pow(0.5, ageDays/30.0)
	if factor > 1 {
		factor = 1
	}
	if factor < floor {
		factor = floor
	}
	return factor
}

// recordRecallHits bumps hit_count/last_recalled_at asynchronously in one
// batched UPDATE so Recall stays fast on the read path.
func (s *Store) recordRecallHits(expID int64, ids []int64) {
	if s == nil || s.db == nil || len(ids) == 0 {
		return
	}
	uniq := make([]int64, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if expID > 0 {
			_, _ = s.db.ExecContext(ctx, `UPDATE memory_entries SET hit_count=hit_count+1, last_recalled_at=now() WHERE id = ANY($1::bigint[]) AND exploration_id=$2`, uniq, expID)
		} else {
			_, _ = s.db.ExecContext(ctx, `UPDATE memory_entries SET hit_count=hit_count+1, last_recalled_at=now() WHERE id = ANY($1::bigint[])`, uniq)
		}
	}()
}

const activeMemWhere = `exploration_id=$1 AND status='active'
  AND (expires_at IS NULL OR expires_at > now())`

func (m *Memory) recallMemoryFTS(ctx context.Context, text string, kinds []string, limit int) ([]Hit, error) {
	frag, kargs := kindFilter(kinds, 4)
	args := []any{m.expID, text, limit}
	args = append(args, kargs...)
	rows, err := m.st.db.QueryContext(ctx, `
SELECT id, kind, category, title, left(content, 300), refs, created_at, confidence, provenance, COALESCE(last_recalled_at, created_at), scope, entity_type, conflict_status, COALESCE(traffic_ref,'')
FROM memory_entries
WHERE `+activeMemWhere+` AND search @@ websearch_to_tsquery('english', $2)`+frag+`
ORDER BY ts_rank_cd(search, websearch_to_tsquery('english', $2)) DESC, last_seen_at DESC
LIMIT $3`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMemoryRows(rows, SourceMemory)
}

func (m *Memory) recallMemoryTrgm(ctx context.Context, text string, kinds []string, limit int) ([]Hit, error) {
	frag, kargs := kindFilter(kinds, 4)
	args := []any{m.expID, text, limit}
	args = append(args, kargs...)
	rows, err := m.st.db.QueryContext(ctx, `
SELECT id, kind, category, title, left(content, 300), refs, created_at, confidence, provenance, COALESCE(last_recalled_at, created_at), scope, entity_type, conflict_status, COALESCE(traffic_ref,'')
FROM memory_entries
WHERE `+activeMemWhere+`
  AND (title || ' ' || content) % $2`+frag+`
ORDER BY similarity(title || ' ' || content, $2) DESC, last_seen_at DESC
LIMIT $3`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMemoryRows(rows, SourceMemory)
}

func (m *Memory) recallMemoryVector(ctx context.Context, emb []float32, kinds []string, limit int) ([]Hit, error) {
	if !m.st.hasVector(ctx) {
		return nil, errors.New("memory: pgvector unavailable")
	}
	frag, kargs := kindFilter(kinds, 4)
	args := []any{m.expID, pgvector.NewVector(emb), limit}
	args = append(args, kargs...)
	rows, err := m.st.db.QueryContext(ctx, `
SELECT id, kind, category, title, left(content, 300), refs, created_at, confidence, provenance, COALESCE(last_recalled_at, created_at), scope, entity_type, conflict_status, COALESCE(traffic_ref,'')
FROM memory_entries
WHERE `+activeMemWhere+` AND embedding IS NOT NULL`+frag+`
ORDER BY embedding <=> $2
LIMIT $3`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMemoryRows(rows, SourceMemory)
}

func scanMemoryRows(rows *sql.Rows, source string) ([]Hit, error) {
	var out []Hit
	for rows.Next() {
		var h Hit
		if err := rows.Scan(&h.ID, &h.Kind, &h.Category, &h.Title, &h.Snippet, &h.Refs, &h.CreatedAt,
			&h.Confidence, &h.Provenance, &h.LastRecalledAt, &h.Scope, &h.EntityType, &h.ConflictStatus, &h.TrafficRef); err != nil {
			return nil, err
		}
		h.Source = source
		out = append(out, h)
	}
	return out, rows.Err()
}

func (m *Memory) recallNodeFTS(ctx context.Context, text string, limit int) ([]Hit, error) {
	rows, err := m.st.db.QueryContext(ctx, `
SELECT id, kind, state, coalesce(payload->>'summary',''), created_at
FROM exploration_nodes
WHERE exploration_id=$1 AND kind IN ('fact','finding','hint','digest')
  AND delete_reason IS NULL AND state <> 'dismissed'
  AND `+nodeTextExpr+` @@ websearch_to_tsquery('english', $2)
ORDER BY ts_rank_cd(`+nodeTextExpr+`, websearch_to_tsquery('english', $2)) DESC, id DESC
LIMIT $3`, m.expID, text, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodeRows(rows)
}

func (m *Memory) recallNodeTrgm(ctx context.Context, text string, limit int) ([]Hit, error) {
	rows, err := m.st.db.QueryContext(ctx, `
SELECT id, kind, state, coalesce(payload->>'summary',''), created_at
FROM exploration_nodes
WHERE exploration_id=$1 AND kind IN ('fact','finding','hint','digest')
  AND delete_reason IS NULL AND state <> 'dismissed'
  AND `+nodeTrgmExpr+` % $2
ORDER BY similarity(`+nodeTrgmExpr+`, $2) DESC, id DESC
LIMIT $3`, m.expID, text, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodeRows(rows)
}

func scanNodeRows(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]Hit, error) {
	var out []Hit
	for rows.Next() {
		var h Hit
		var snippet string
		if err := rows.Scan(&h.ID, &h.Kind, &h.State, &snippet, &h.CreatedAt); err != nil {
			return nil, err
		}
		h.Source = SourceNode
		h.Snippet = snippet
		if len(h.Snippet) > 300 {
			h.Snippet = h.Snippet[:300]
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (m *Memory) recallActivity(ctx context.Context, text string, limit int) ([]Hit, error) {
	// FTS and trigram fused inside one channel list: activity rows are
	// high-volume, so return the union ordered by best rank.
	rows, err := m.st.db.QueryContext(ctx, `
SELECT id, kind, coalesce(summary,''), created_at,
       ts_rank_cd(`+actTextExpr+`, websearch_to_tsquery('english', $2)) AS fts,
       similarity(`+actTrgmExpr+`, $2) AS trgm
FROM activity
WHERE exploration_id=$1 AND kind IN ('thinking','result','text','tool_result')
  AND (`+actTextExpr+` @@ websearch_to_tsquery('english', $2)
       OR `+actTrgmExpr+` % $2)
ORDER BY GREATEST(fts, trgm) DESC, id DESC
LIMIT $3`, m.expID, text, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Hit
	for rows.Next() {
		var h Hit
		var fts, trgm float64
		if err := rows.Scan(&h.ID, &h.Kind, &h.Snippet, &h.CreatedAt, &fts, &trgm); err != nil {
			return nil, err
		}
		h.Source = SourceActivity
		if len(h.Snippet) > 300 {
			h.Snippet = h.Snippet[:300]
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// CompanyScope returns a handle bound to one company: every write/recall goes
// through the company_id scope instead of the exploration scope. Cross-task
// memory: what one task's worker confirms (a dead end, a working bypass, a
// credential shape) is visible to every later task of the same company.
type Company struct {
	st        *Store
	companyID int64
}

// Company returns the company-scoped memory handle.
func (s *Store) Company(companyID int64) *Company {
	return &Company{st: s, companyID: companyID}
}

// Remember writes e into the company scope, deduplicating on
// (company_id, category, content_hash). Returns the row id and whether it was new.
func (c *Company) Remember(ctx context.Context, e Entry) (int64, bool, error) {
	if c.st == nil || c.st.db == nil {
		return 0, false, errNoDB
	}
	if c.companyID <= 0 {
		return 0, false, errors.New("memory: company id is required")
	}
	content := strings.TrimSpace(e.Content)
	if content == "" {
		return 0, false, errors.New("memory: content is required")
	}
	kind := orDefault(e.Kind, KindSemantic)
	if kind != KindEpisodic && kind != KindSemantic {
		return 0, false, fmt.Errorf("memory: invalid kind %q", kind)
	}
	scope := validScope(e.Scope)
	if strings.TrimSpace(e.Scope) == "" {
		scope = ScopeCompany
	}
	if (scope == ScopeCompany || scope == ScopeGlobal) && !CanPromoteToScope(e, scope) {
		return 0, false, fmt.Errorf("memory: promotion to %s scope blocked by anti-poisoning gate", scope)
	}
	provenance := normalizeProvenance(e.Provenance)
	entityType := entityTypeOrDefault(e.EntityType)
	host := strings.ToLower(strings.TrimSpace(e.Host))
	entityKey := strings.TrimSpace(e.EntityKey)
	if entityKey == "" && host != "" {
		entityKey = host + "|" + entityType
	}
	confidence := e.Confidence
	if confidence <= 0 {
		confidence = 0.5
	}
	if confidence > 1 {
		confidence = 1
	}
	structured := []byte("{}")
	if e.StructuredData != nil {
		if b, err := json.Marshal(e.StructuredData); err == nil {
			structured = b
		}
	}
	meta := []byte("{}")
	if e.Metadata != nil {
		if b, err := json.Marshal(e.Metadata); err == nil {
			meta = b
		}
	}
	var expires any
	if e.TTL != 0 {
		expires = time.Now().Add(e.TTL)
	}
	contentHash := hash(content)
	conflictStatus := ConflictNone
	var supersedesID int64
	if entityKey != "" {
		var oldID int64
		var oldProv string
		var oldAt time.Time
		err := c.st.db.QueryRowContext(ctx, `
SELECT id, provenance, COALESCE(last_seen_at, created_at)
FROM memory_entries
WHERE company_id=$1 AND status='active' AND scope=$2 AND host=$3 AND entity_type=$4 AND entity_key=$5 AND content_hash<>$6
ORDER BY id DESC LIMIT 1`, c.companyID, scope, host, entityType, entityKey, contentHash).Scan(&oldID, &oldProv, &oldAt)
		if err == nil {
			newW, oldW := provenanceWeight(provenance), provenanceWeight(oldProv)
			if newW > oldW || (newW == oldW && !time.Now().Before(oldAt)) {
				if _, uerr := c.st.db.ExecContext(ctx, `UPDATE memory_entries SET status='superseded' WHERE id=$1 AND status='active'`, oldID); uerr == nil {
					supersedesID = oldID
					conflictStatus = ConflictResolved
				} else {
					return 0, false, uerr
				}
			} else {
				conflictStatus = ConflictPendingReview
			}
		} else if err != sql.ErrNoRows {
			return 0, false, err
		}
	}
	var id int64
	var inserted bool
	err := c.st.db.QueryRowContext(ctx, `
INSERT INTO memory_entries
    (exploration_id, company_id, kind, category, title, content, content_hash, expires_at,
     scope, entity_type, host, entity_key, structured_data, provenance, traffic_ref,
     confidence, conflict_status, supersedes_id, metadata)
VALUES (NULL, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
ON CONFLICT (company_id, category, content_hash) WHERE company_id IS NOT NULL DO UPDATE SET
    refs = memory_entries.refs + 1,
    last_seen_at = now(),
    kind = EXCLUDED.kind,
    title = EXCLUDED.title,
    content = EXCLUDED.content,
    expires_at = COALESCE(EXCLUDED.expires_at, memory_entries.expires_at),
    scope = EXCLUDED.scope,
    entity_type = EXCLUDED.entity_type,
    host = EXCLUDED.host,
    entity_key = EXCLUDED.entity_key,
    structured_data = EXCLUDED.structured_data,
    provenance = EXCLUDED.provenance,
    traffic_ref = COALESCE(NULLIF(EXCLUDED.traffic_ref,''), memory_entries.traffic_ref),
    confidence = GREATEST(memory_entries.confidence, EXCLUDED.confidence),
    conflict_status = EXCLUDED.conflict_status,
    supersedes_id = COALESCE(EXCLUDED.supersedes_id, memory_entries.supersedes_id),
    metadata = EXCLUDED.metadata,
    status = 'active'
RETURNING id, (xmax = 0)`,
		c.companyID, kind, orDefault(e.Category, "note"), e.Title, content, contentHash, expires,
		scope, entityType, host, entityKey, structured, provenance, strings.TrimSpace(e.TrafficRef),
		confidence, conflictStatus, nullID(supersedesID), meta).Scan(&id, &inserted)
	if err != nil {
		return 0, false, err
	}
	return id, inserted, nil
}

// SupersedeContent retires the active company row matching oldCategory and
// oldContent, then writes newEntry. Same-hash corrections update in place.
func (c *Company) SupersedeContent(ctx context.Context, oldCategory, oldContent string, newEntry Entry) error {
	if c.st == nil || c.st.db == nil {
		return errNoDB
	}
	if c.companyID <= 0 {
		return errors.New("memory: company id is required")
	}
	oldContent = strings.TrimSpace(oldContent)
	newContent := strings.TrimSpace(newEntry.Content)
	oldCategory = orDefault(oldCategory, "note")
	if oldContent == "" {
		if newContent == "" {
			return nil
		}
		_, _, err := c.Remember(ctx, newEntry)
		return err
	}
	newCategory := orDefault(newEntry.Category, "note")
	if newContent != "" && oldCategory == newCategory && hash(oldContent) == hash(newContent) {
		_, _, err := c.Remember(ctx, newEntry)
		return err
	}
	if _, err := c.st.db.ExecContext(ctx, `
UPDATE memory_entries SET status='superseded'
WHERE company_id=$1 AND category=$2 AND content_hash=$3 AND status='active'`,
		c.companyID, oldCategory, hash(oldContent)); err != nil {
		return err
	}
	if newContent == "" || orDefault(newEntry.Kind, KindSemantic) != KindSemantic {
		return nil
	}
	_, _, err := c.Remember(ctx, newEntry)
	return err
}

// Recall runs FTS + trigram recall over the company's active memory entries,
// fused with RRF (same math as Memory.Recall's memory channels).
func (c *Company) Recall(ctx context.Context, q RecallQuery) ([]Hit, error) {
	if c.st == nil || c.st.db == nil {
		return nil, errNoDB
	}
	if c.companyID <= 0 {
		return nil, errors.New("memory: company id is required")
	}
	text := strings.TrimSpace(q.Text)
	if text == "" {
		return nil, errors.New("memory: query text is required")
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 8
	}
	if limit > 50 {
		limit = 50
	}
	frag, kargs := kindFilter(q.Kinds, 4)
	run := func(sqlText string) ([]Hit, error) {
		args := []any{c.companyID, text, limit}
		args = append(args, kargs...)
		rows, err := c.st.db.QueryContext(ctx, sqlText, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanMemoryRows(rows, SourceMemory)
	}
	fts, errFts := run(`
SELECT id, kind, category, title, left(content, 300), refs, created_at, confidence, provenance, COALESCE(last_recalled_at, created_at), scope, entity_type, conflict_status, COALESCE(traffic_ref,'')
FROM memory_entries
WHERE company_id=$1 AND status='active'
  AND (expires_at IS NULL OR expires_at > now())
  AND search @@ websearch_to_tsquery('english', $2)` + frag + `
ORDER BY ts_rank_cd(search, websearch_to_tsquery('english', $2)) DESC, last_seen_at DESC
LIMIT $3`)
	trgm, errTrgm := run(`
SELECT id, kind, category, title, left(content, 300), refs, created_at, confidence, provenance, COALESCE(last_recalled_at, created_at), scope, entity_type, conflict_status, COALESCE(traffic_ref,'')
FROM memory_entries
WHERE company_id=$1 AND status='active'
  AND (expires_at IS NULL OR expires_at > now())
  AND (title || ' ' || content) % $2` + frag + `
ORDER BY similarity(title || ' ' || content, $2) DESC, last_seen_at DESC
LIMIT $3`)
	if errFts != nil && errTrgm != nil {
		return nil, errFts
	}
	type key struct {
		src string
		id  int64
	}
	fused := map[key]*Hit{}
	var recalled []int64
	add := func(hits []Hit) {
		for i, h := range hits {
			k := key{h.Source, h.ID}
			cur, ok := fused[k]
			if !ok {
				cp := h
				cur = &cp
				fused[k] = cur
			}
			cur.Score += memoryHitDecayFactor(h) / float64(rrfK+i+1)
		}
	}
	add(fts)
	add(trgm)
	out := make([]Hit, 0, len(fused))
	for _, h := range fused {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	for _, h := range out {
		if h.Source == SourceMemory && h.ID > 0 {
			recalled = append(recalled, h.ID)
		}
	}
	c.st.recordRecallHits(0, recalled)
	return out, nil
}
