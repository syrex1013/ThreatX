package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/memory"
)

func (s *Server) registerMemoryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/memory", s.listMemoryEntries)
	mux.HandleFunc("GET /api/memory/conflicts", s.listMemoryConflicts)
	mux.HandleFunc("POST /api/memory/consolidate", s.consolidateMemory)
	mux.HandleFunc("POST /api/memory/import", s.importMemoryEntries)
	mux.HandleFunc("GET /api/memory/export", s.exportMemoryEntries)
	mux.HandleFunc("POST /api/memory/{id}/resolve", s.resolveMemoryConflict)
}

func (s *Server) memoryExploration(taskID int64) (int64, []int64, bool) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return 0, nil, false
	}
	t, err := s.m.pg.GetTask(taskID)
	if err != nil || t == nil {
		return 0, nil, false
	}
	companies, _ := s.m.pg.TaskCompaniesForExploration(context.Background(), t.ExplorationID)
	return t.ExplorationID, companies, true
}

type memoryEntryDTO struct {
	ID             int64      `json:"id"`
	Kind           string     `json:"kind"`
	Category       string     `json:"category"`
	Title          string     `json:"title"`
	Content        string     `json:"content"`
	Scope          string     `json:"scope"`
	EntityType     string     `json:"entity_type"`
	Host           string     `json:"host"`
	EntityKey      string     `json:"entity_key"`
	StructuredData any        `json:"structured_data,omitempty"`
	Provenance     string     `json:"provenance"`
	TrafficRef     string     `json:"traffic_ref,omitempty"`
	Confidence     float64    `json:"confidence"`
	HitCount       int        `json:"hit_count"`
	LastRecalledAt *time.Time `json:"last_recalled_at,omitempty"`
	ConflictStatus string     `json:"conflict_status"`
	SupersedesID   int64      `json:"supersedes_id,omitempty"`
	Status         string     `json:"status"`
	Refs           int        `json:"refs"`
	CreatedAt      time.Time  `json:"created_at"`
	Metadata       any        `json:"metadata,omitempty"`
}

func scanMemoryDTO(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]memoryEntryDTO, error) {
	var out []memoryEntryDTO
	for rows.Next() {
		var d memoryEntryDTO
		var sd, meta []byte
		var lastRec *time.Time
		var sup *int64
		if err := rows.Scan(&d.ID, &d.Kind, &d.Category, &d.Title, &d.Content, &d.Scope, &d.EntityType,
			&d.Host, &d.EntityKey, &sd, &d.Provenance, &d.TrafficRef, &d.Confidence, &d.HitCount,
			&d.LastRecalledAt, &d.ConflictStatus, &sup, &d.Status, &d.Refs, &d.CreatedAt, &meta); err != nil {
			return nil, err
		}
		if sup != nil {
			d.SupersedesID = *sup
		}
		if len(sd) > 0 && string(sd) != "{}" {
			var v any
			if json.Unmarshal(sd, &v) == nil {
				d.StructuredData = v
			}
		}
		if len(meta) > 0 && string(meta) != "{}" {
			var v any
			if json.Unmarshal(meta, &v) == nil {
				d.Metadata = v
			}
		}
		_ = lastRec
		out = append(out, d)
	}
	return out, rows.Err()
}

const memoryEntrySelect = `id, kind, category, title, content, scope, entity_type, host, entity_key,
 structured_data, provenance, traffic_ref, confidence, hit_count, last_recalled_at,
 conflict_status, supersedes_id, status, refs, created_at, metadata`

func (s *Server) listMemoryEntries(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	taskID, _ := strconv.ParseInt(strings.TrimSpace(q.Get("task_id")), 10, 64)
	if taskID <= 0 {
		writeErr(w, 400, "task_id is required")
		return
	}
	expID, companies, ok := s.memoryExploration(taskID)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	where := []string{`status <> 'expired'`, `(exploration_id=$1 OR company_id = ANY($2::bigint[]))`}
	args := []any{expID, companies}
	if scope := strings.TrimSpace(q.Get("scope")); scope != "" {
		args = append(args, scope)
		where = append(where, "scope=$"+strconv.Itoa(len(args)))
	}
	if cs := strings.TrimSpace(q.Get("conflict_status")); cs != "" {
		args = append(args, cs)
		where = append(where, "conflict_status=$"+strconv.Itoa(len(args)))
	}
	if prov := strings.TrimSpace(q.Get("provenance")); prov != "" {
		args = append(args, prov)
		where = append(where, "provenance=$"+strconv.Itoa(len(args)))
	}
	if host := strings.TrimSpace(q.Get("host")); host != "" {
		args = append(args, strings.ToLower(host))
		where = append(where, "host=$"+strconv.Itoa(len(args)))
	}
	args = append(args, limit)
	rows, err := pg.QueryContext(r.Context(), `SELECT `+memoryEntrySelect+` FROM memory_entries WHERE `+
		strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	entries, err := scanMemoryDTO(rows)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"entries": entries, "count": len(entries)})
}

func (s *Server) listMemoryConflicts(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("task_id")), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if taskID <= 0 {
		entries, err := memory.ListConflicts(r.Context(), pg, limit)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"conflicts": entries, "count": len(entries)})
		return
	}
	expID, companies, ok := s.memoryExploration(taskID)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	rows, err := pg.QueryContext(r.Context(), `SELECT `+memoryEntrySelect+` FROM memory_entries
		WHERE status='active' AND conflict_status='pending_review'
		  AND (exploration_id=$1 OR company_id = ANY($2::bigint[]))
		ORDER BY created_at DESC LIMIT $3`, expID, companies, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	entries, err := scanMemoryDTO(rows)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"conflicts": entries, "count": len(entries)})
}

func (s *Server) resolveMemoryConflict(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad memory id")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := memory.ResolveConflict(r.Context(), pg, id, req.Action); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "action": req.Action, "resolved": true})
}

func (s *Server) consolidateMemory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		TaskID int64 `json:"task_id"`
	}
	_ = decode(w, r, &req)
	if req.TaskID > 0 {
		expID, _, ok := s.memoryExploration(req.TaskID)
		if !ok {
			writeErr(w, 404, "task not found")
			return
		}
		n, err := memory.ConsolidateTask(r.Context(), pg, expID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"promoted": n, "exploration_id": expID})
		return
	}
	n, err := memory.ConsolidateAll(r.Context(), pg, 100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"promoted": n})
}

func (s *Server) exportMemoryEntries(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("task_id")), 10, 64)
	if taskID <= 0 {
		writeErr(w, 400, "task_id is required")
		return
	}
	expID, companies, ok := s.memoryExploration(taskID)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	rows, err := pg.QueryContext(r.Context(), `SELECT `+memoryEntrySelect+` FROM memory_entries
		WHERE exploration_id=$1 OR company_id = ANY($2::bigint[]) ORDER BY id`, expID, companies)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	entries, err := scanMemoryDTO(rows)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"version": 1, "task_id": taskID, "entries": entries, "count": len(entries)})
}

func (s *Server) importMemoryEntries(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		TaskID  int64            `json:"task_id"`
		Entries []memoryEntryDTO `json:"entries"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.TaskID <= 0 {
		writeErr(w, 400, "task_id is required")
		return
	}
	expID, _, ok := s.memoryExploration(req.TaskID)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	mem := memory.New(pg).Scope(expID)
	imported, skipped, blocked := 0, 0, 0
	for _, d := range req.Entries {
		if strings.TrimSpace(d.Content) == "" {
			skipped++
			continue
		}
		scope := d.Scope
		if scope == "" {
			scope = memory.ScopeTask
		}
		entry := memory.Entry{
			Kind: d.Kind, Category: d.Category, Title: d.Title, Content: d.Content,
			Scope: scope, EntityType: d.EntityType, Host: d.Host, EntityKey: d.EntityKey,
			Provenance: d.Provenance, TrafficRef: d.TrafficRef, Confidence: d.Confidence,
		}
		if sd, ok := d.StructuredData.(map[string]any); ok {
			entry.StructuredData = sd
		}
		if md, ok := d.Metadata.(map[string]any); ok {
			entry.Metadata = md
		}
		if (scope == memory.ScopeCompany || scope == memory.ScopeGlobal) && !memory.CanPromoteToScope(entry, scope) {
			blocked++
			continue
		}
		if _, _, err := mem.Remember(r.Context(), entry); err != nil {
			skipped++
			continue
		}
		imported++
	}
	writeJSON(w, 200, map[string]any{"imported": imported, "skipped": skipped, "blocked": blocked})
}

// memoryMaintenanceLoop periodically consolidates episodic memory into semantic
// memory (bounded per tick). Runs until ctx is cancelled.
func (s *Server) memoryMaintenanceLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.m == nil || s.m.pg == nil {
				continue
			}
			tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			_, _ = memory.MemoryMaintenanceTick(tctx, s.m.pg)
			cancel()
		}
	}
}
