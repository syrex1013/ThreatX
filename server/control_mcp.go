package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/chains"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/memory"
	"github.com/syrex1013/ThreatX/traffic"
)

const controlMCPEnv = "THREATX_CONTROL_MCP_TOKEN"

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func mcpString(a map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := a[k]; ok {
			switch x := v.(type) {
			case string:
				if strings.TrimSpace(x) != "" {
					return strings.TrimSpace(x)
				}
			case float64:
				return strconv.FormatInt(int64(x), 10)
			case json.Number:
				return x.String()
			}
		}
	}
	return ""
}

func mcpInt(a map[string]any, def int, keys ...string) int {
	s := mcpString(a, keys...)
	if s == "" {
		return def
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return int(f)
	}
	return def
}

func mcpInt64(a map[string]any, keys ...string) int64 {
	s := mcpString(a, keys...)
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func mcpInt64List(a map[string]any, key string) []int64 {
	raw, ok := a[key]
	if !ok {
		return nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []int64
	for _, x := range arr {
		switch v := x.(type) {
		case float64:
			if v > 0 {
				out = append(out, int64(v))
			}
		case string:
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				out = append(out, n)
			}
		}
	}
	return out
}

func (s *Server) controlMCPTools() []mcpToolDef {
	obj := func(props map[string]any, required ...string) map[string]any {
		m := map[string]any{"type": "object", "properties": props}
		if len(required) > 0 {
			m["required"] = required
		}
		return m
	}
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	intp := func(desc string) map[string]any { return map[string]any{"type": "integer", "description": desc} }
	arr := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": desc}
	}
	return []mcpToolDef{
		{Name: "list_tasks", Description: "List task ids, names, lifecycle status and goals (read-only).", InputSchema: obj(map[string]any{})},
		{Name: "task_status", Description: "Read one task's lifecycle status, pause/queue flags and counts.", InputSchema: obj(map[string]any{"task_id": intp("task id")}, "task_id")},
		{Name: "list_workers", Description: "List running/active worker intents across tasks.", InputSchema: obj(map[string]any{"task_id": intp("optional task id filter")})},
		{Name: "list_findings", Description: "List findings with compact metadata (no raw traffic bodies).", InputSchema: obj(map[string]any{"task_id": intp("optional task id"), "limit": intp("limit (default 50, max 200)"), "status": str("optional status filter")})},
		{Name: "get_poc_bundle", Description: "Export the proof-carrying JSON bundle for a finding (redacted traffic + verifier trace + replay spec).", InputSchema: obj(map[string]any{"finding_id": intp("finding id")}, "finding_id")},
		{Name: "search_traffic", Description: "Search captured traffic metadata. Bodies are not returned.", InputSchema: obj(map[string]any{"host": str("host substring"), "query": str("metadata/body search"), "body": str("body substring"), "method": str("HTTP method"), "page": intp("page (default 0)"), "size": intp("page size (default 25, max 100)")})},
		{Name: "memory_search", Description: "Hybrid recall over task/company memory entries.", InputSchema: obj(map[string]any{"query": str("search query"), "task_id": intp("optional task id scope"), "limit": intp("limit (default 10, max 50)")}, "query")},
		{Name: "list_gap_chains", Description: "List capability gap chains one capability short of closing an open goal.", InputSchema: obj(map[string]any{"task_id": intp("task id"), "exploration_id": intp("exploration id")})},
		{Name: "pause_task", Description: "Pause a task's planner/worker loops (audited control).", InputSchema: obj(map[string]any{"task_id": intp("task id")}, "task_id")},
		{Name: "resume_task", Description: "Resume a paused task (audited control).", InputSchema: obj(map[string]any{"task_id": intp("task id")}, "task_id")},
		{Name: "add_intent", Description: "Add one exploration intent to a task (audited control).", InputSchema: obj(map[string]any{"task_id": intp("task id"), "summary": str("intent summary"), "priority": intp("priority 1-10 (default 5)"), "asset_ids": arr("optional asset ids"), "parent_ids": arr("optional fact/finding ids")}, "task_id", "summary")},
		{Name: "steer_work", Description: "Inject a mid-run steering message into a running intent (audited control).", InputSchema: obj(map[string]any{"intent_id": intp("intent id"), "message": str("steering message")}, "intent_id", "message")},
		{Name: "dismiss_finding", Description: "Dismiss a finding as false_positive/ignored/duplicate (audited control).", InputSchema: obj(map[string]any{"finding_id": intp("finding id"), "reason": str("reason"), "status": str("false_positive|ignored|duplicate (default false_positive)")}, "finding_id")},
		{Name: "retest_finding", Description: "Retest a finding deterministically first, falling back to the retester agent when inconclusive (audited control).", InputSchema: obj(map[string]any{"finding_id": intp("finding id"), "notes": str("optional retest notes")}, "finding_id")},
	}
}

func (s *Server) controlMCP(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(os.Getenv(controlMCPEnv))
	if token == "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	got := ""
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		got = strings.TrimSpace(auth[7:])
	}
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="threatx-control-mcp"`)
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req mcpRPCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeMCPError(w, nil, -32700, "parse error: "+err.Error())
		return
	}
	// JSON-RPC notifications (no id) are acknowledged with 202.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Method)) {
	case "initialize":
		writeMCPResult(w, req.ID, map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "threatx-control", "version": "1.0"},
		})
	case "ping":
		writeMCPResult(w, req.ID, map[string]any{})
	case "tools/list":
		writeMCPResult(w, req.ID, map[string]any{"tools": s.controlMCPTools()})
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &params); err != nil {
				writeMCPError(w, req.ID, -32602, "invalid params: "+err.Error())
				return
			}
		}
		if params.Arguments == nil {
			params.Arguments = map[string]any{}
		}
		out, err := s.dispatchControlMCPTool(r.Context(), params.Name, params.Arguments)
		if err != nil {
			writeMCPResult(w, req.ID, map[string]any{
				"content": []map[string]any{{"type": "text", "text": err.Error()}},
				"isError": true,
			})
			return
		}
		raw, _ := json.Marshal(out)
		writeMCPResult(w, req.ID, map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(raw)}},
			"isError": false,
		})
	default:
		writeMCPError(w, req.ID, -32601, "method not found")
	}
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
}

func (s *Server) auditControlMCP(ctx context.Context, name, target string, args map[string]any) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	// Never store secrets: only keep small scalar arguments.
	safe := map[string]any{}
	for k, v := range args {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "cookie") || strings.Contains(lk, "password") {
			safe[k] = "[redacted]"
			continue
		}
		switch v.(type) {
		case string, float64, bool, []any:
			safe[k] = v
		}
	}
	detail, _ := json.Marshal(safe)
	_ = s.m.pg.RecordAudit(db.AuditEvent{
		Actor: "control-mcp", Role: "operator", Action: "control_mcp." + name,
		Target: target, Detail: detail,
	})
}

func (s *Server) dispatchControlMCPTool(ctx context.Context, name string, args map[string]any) (any, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("server unavailable")
	}
	controls := map[string]bool{
		"pause_task": true, "resume_task": true, "add_intent": true, "steer_work": true,
		"dismiss_finding": true, "retest_finding": true,
	}
	if controls[name] {
		target := mcpString(args, "task_id", "finding_id", "intent_id")
		s.auditControlMCP(ctx, name, target, args)
	}
	switch name {
	case "list_tasks":
		out := []map[string]any{}
		for _, t := range s.m.List() {
			lc := t.lifecycleSnapshot()
			out = append(out, map[string]any{
				"id": t.ID, "name": t.Name, "status": lc.Status, "paused": lc.Paused, "queued": lc.Queued,
				"goal": t.Goal, "created_at": t.CreatedAt,
			})
		}
		return map[string]any{"tasks": out}, nil
	case "task_status":
		id := mcpString(args, "task_id")
		t, ok := s.m.Task(id)
		if !ok {
			return nil, fmt.Errorf("task not found")
		}
		lc := t.lifecycleSnapshot()
		res := map[string]any{
			"id": t.ID, "name": t.Name, "status": lc.Status, "paused": lc.Paused, "queued": lc.Queued,
			"goal": t.Goal, "description": t.Description, "created_at": t.CreatedAt,
		}
		if t.Store != nil {
			if stats, err := t.Store.Stats(); err == nil {
				res["node_counts"] = stats
			}
		}
		return res, nil
	case "list_workers":
		filter := mcpString(args, "task_id")
		workers := []map[string]any{}
		for _, t := range s.m.List() {
			if filter != "" && t.ID != filter {
				continue
			}
			if t.Store == nil {
				continue
			}
			intents, _ := t.Store.ListByKind(db.KindIntent, 200)
			for _, n := range intents {
				if n.State != "running" {
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				workers = append(workers, map[string]any{
					"task_id": t.ID, "intent_id": n.ID, "state": n.State, "owner": n.Owner,
					"summary": p["summary"],
				})
			}
		}
		res := map[string]any{"workers": workers, "concurrency": s.m.Workers()}
		return res, nil
	case "list_findings":
		limit := mcpInt(args, 50, "limit")
		if limit <= 0 || limit > 200 {
			limit = 50
		}
		filter := db.FindingFilter{}
		if tid := mcpString(args, "task_id"); tid != "" {
			filter.TaskID = tid
		}
		if st := mcpString(args, "status"); st != "" {
			filter.Status = st
		}
		fs, err := s.m.pg.ListFindingsFiltered(filter, limit)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(fs))
		for _, f := range fs {
			out = append(out, map[string]any{
				"id": f.ID, "task_id": f.TaskID, "vulnclass": f.VulnClass, "name": f.Name,
				"severity": f.Severity, "status": f.Status, "verification_status": f.VerificationStatus,
				"summary": f.Summary, "created_at": f.CreatedAt,
			})
		}
		return map[string]any{"findings": out}, nil
	case "get_poc_bundle":
		fid := mcpInt64(args, "finding_id")
		if fid <= 0 {
			return nil, fmt.Errorf("finding_id is required")
		}
		f, err := s.m.pg.GetFinding(fid)
		if err != nil || f == nil {
			return nil, fmt.Errorf("finding not found")
		}
		bundle, _, err := s.buildPocBundle(ctx, f)
		if err != nil {
			return nil, err
		}
		return bundle, nil
	case "search_traffic":
		tr := s.m.Traffic()
		if tr == nil {
			return nil, fmt.Errorf("traffic disabled")
		}
		size := mcpInt(args, 25, "size")
		if size <= 0 || size > 100 {
			size = 25
		}
		page := mcpInt(args, 0, "page")
		pq := traffic.PageQuery{
			Host: mcpString(args, "host"), Method: mcpString(args, "method"),
			Query: mcpString(args, "query"), Body: mcpString(args, "body"),
			Sort: "ts", Order: "desc",
		}
		rows, total, err := tr.Page(pq, page, size)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(rows))
		for _, m := range rows {
			out = append(out, map[string]any{
				"id": m.ID, "ts": m.TS, "host": m.Host, "method": m.Method,
				"url": m.URL, "status": m.Status, "resp_len": m.RespLen,
			})
		}
		return map[string]any{"exchanges": out, "total": total, "page": page, "size": size}, nil
	case "memory_search":
		q := mcpString(args, "query")
		if q == "" {
			return nil, fmt.Errorf("query is required")
		}
		limit := mcpInt(args, 10, "limit")
		if limit <= 0 || limit > 50 {
			limit = 10
		}
		expID := int64(0)
		if tid := mcpInt64(args, "task_id"); tid > 0 {
			if t, err := s.m.pg.GetTask(tid); err == nil && t != nil {
				expID = t.ExplorationID
			}
		}
		if expID <= 0 {
			return nil, fmt.Errorf("task_id is required for scoped memory recall")
		}
		companies, _ := s.m.pg.TaskCompaniesForExploration(ctx, expID)
		hits, err := memory.New(s.m.pg).Scope(expID).Recall(ctx, memory.RecallQuery{Text: q, Limit: limit, CompanyIDs: companies})
		if err != nil {
			return nil, err
		}
		return map[string]any{"hits": hits}, nil
	case "list_gap_chains":
		expID := mcpInt64(args, "exploration_id")
		if expID <= 0 {
			if tid := mcpInt64(args, "task_id"); tid > 0 {
				if t, err := s.m.pg.GetTask(tid); err == nil && t != nil {
					expID = t.ExplorationID
				}
			}
		}
		if expID <= 0 {
			return nil, fmt.Errorf("task_id or exploration_id is required")
		}
		cs, err := chains.ComputeGapChains(ctx, s.m.pg, expID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"gap_chains": cs}, nil
	case "pause_task", "resume_task":
		id := mcpString(args, "task_id")
		t, ok := s.m.Task(id)
		if !ok {
			return nil, fmt.Errorf("task not found")
		}
		action := "pause"
		if name == "resume_task" {
			action = "resume"
		}
		result, err := s.applyTaskControl(t, action)
		if err != nil {
			return nil, err
		}
		return result, nil
	case "add_intent":
		id := mcpString(args, "task_id")
		t, ok := s.m.Task(id)
		if !ok {
			return nil, fmt.Errorf("task not found")
		}
		summary := mcpString(args, "summary")
		if summary == "" {
			return nil, fmt.Errorf("summary is required")
		}
		if len([]rune(summary)) > 4000 {
			return nil, fmt.Errorf("summary too long")
		}
		priority := mcpInt(args, 5, "priority")
		if priority < 1 {
			priority = 1
		}
		if priority > 10 {
			priority = 10
		}
		assetIDs := mcpInt64List(args, "asset_ids")
		assetKey := db.NormalizeCompletedAssetKey(assetIDs, summary)
		payload := map[string]any{
			"summary": summary, "source": "control_mcp", "action_category": "verify",
			"asset_key": assetKey, "dedup_key": db.CompletedActionDedupKey(assetKey, "verify"),
		}
		if len(assetIDs) > 0 {
			payload["asset_ids"] = assetIDs
		}
		newID, err := t.Store.AddIntent(payload, priority, assetIDs, "control-mcp")
		if err != nil {
			return nil, err
		}
		for _, pid := range mcpInt64List(args, "parent_ids") {
			_ = t.Store.Link(pid, db.RelDerivedFrom, newID)
		}
		if origin, _ := t.Store.OriginFactID(); origin > 0 {
			_ = t.Store.Link(origin, db.RelDerivedFrom, newID)
		}
		t.Notify()
		t.NotifyWorkers()
		return map[string]any{"intent_id": newID, "task_id": t.ID}, nil
	case "steer_work":
		intentID := mcpInt64(args, "intent_id")
		msg := mcpString(args, "message")
		if intentID <= 0 || msg == "" {
			return nil, fmt.Errorf("intent_id and message are required")
		}
		if len([]rune(msg)) > 4000 {
			return nil, fmt.Errorf("message too long")
		}
		if s.engine == nil {
			return nil, fmt.Errorf("engine unavailable")
		}
		if err := s.engine.SteerWork(intentID, msg); err != nil {
			return nil, err
		}
		return map[string]any{"steered": intentID}, nil
	case "dismiss_finding":
		fid := mcpInt64(args, "finding_id")
		if fid <= 0 {
			return nil, fmt.Errorf("finding_id is required")
		}
		status := strings.ToLower(strings.TrimSpace(mcpString(args, "status")))
		if status == "" {
			status = db.FindingFalsePositive
		}
		switch status {
		case db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate:
		default:
			return nil, fmt.Errorf("status must be false_positive, ignored, or duplicate")
		}
		from, found, _, err := s.m.pg.SetFindingStatusWithNotify(ctx, fid, status)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("finding not found")
		}
		if reason := regressionReasonForStatus(status); reason != "" {
			s.regressProgressionAfterFinding(ctx, fid, reason)
		}
		return map[string]any{"finding_id": fid, "from": from, "status": status, "reason": mcpString(args, "reason")}, nil
	case "retest_finding":
		fid := mcpInt64(args, "finding_id")
		if fid <= 0 {
			return nil, fmt.Errorf("finding_id is required")
		}
		f, err := s.m.pg.GetFinding(fid)
		if err != nil || f == nil {
			return nil, fmt.Errorf("finding not found")
		}
		notes := mcpString(args, "notes")
		if deterministicVerifierClass(f) != "" && s.m.traffic != nil {
			vctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			result, verr := s.runDeterministicVerifier(vctx, fid)
			cancel()
			if verr == nil && result != nil && (result.Verdict == "verified" || result.Verdict == "not_vulnerable") {
				verdict := "reproduced"
				if result.Verdict == "not_vulnerable" {
					verdict = "fixed"
				}
				retest, conv, created, cerr := s.m.pg.CreateFindingRetest(ctx, fid, notes)
				if cerr != nil {
					return nil, cerr
				}
				if created && conv != nil {
					ev, _ := json.MarshalIndent(result, "", "  ")
					_, _ = s.m.pg.StartFindingRetest(ctx, retest.ID)
					_ = s.m.pg.RecordFindingRetestResult(ctx, conv.ID, verdict, result.Verifier+": "+result.Reason, string(ev))
					_ = s.m.pg.FinishFindingRetest(retest.ID, "completed", "")
					if verdict == "fixed" {
						s.regressProgressionAfterFinding(ctx, fid, "retest returned fixed")
					}
					return map[string]any{"retest_id": retest.ID, "verdict": verdict, "deterministic": result}, nil
				}
				return map[string]any{"retest_id": 0, "verdict": verdict, "deterministic": result}, nil
			}
		}
		queued := s.queueFindingRetest(fid, notes)
		return map[string]any{"finding_id": fid, "queued": queued}, nil
	default:
		return nil, fmt.Errorf("unknown tool %q", name)
	}
}

// controlMCPToolNames returns the sorted tool list (useful for tests/docs).
func (s *Server) controlMCPToolNames() []string {
	defs := s.controlMCPTools()
	names := make([]string, 0, len(defs))
	for _, d := range defs {
		names = append(names, d.Name)
	}
	sort.Strings(names)
	return names
}
