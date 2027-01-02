package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

func (s *Server) registerDualGraphRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/dual-graph", s.taskDualGraph)
	mux.HandleFunc("POST /api/tasks/{id}/dual-graph/test-asset", s.taskDualGraphTestAsset)
}

func (s *Server) taskDualGraph(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	anchors, err := t.Store.Anchors()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	nodes, err := t.Store.Nodes(2000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	edges, err := t.Store.Edges(5000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var coverage *db.CoverageGraphData
	if as := s.m.Assets(); as != nil {
		coverage, _ = as.BuildCoverageGraph(taskID, t.ExpID)
	}
	if coverage == nil {
		coverage = &db.CoverageGraphData{Nodes: []db.CoverageGraphNode{}, Edges: []db.CoverageGraphEdge{}}
	}
	resp := map[string]any{
		"task_id":           taskID,
		"exploration_graph": map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)},
		"asset_graph":       coverage,
		"anchors":           anchors,
	}
	if assetIDStr := strings.TrimSpace(r.URL.Query().Get("asset_id")); assetIDStr != "" {
		var assetID int64
		_, _ = fmt.Sscan(assetIDStr, &assetID)
		if assetID > 0 {
			refs, _ := t.Store.AssetRefsWithSources(assetID)
			intents, facts, findings := []CoverageAssetRefDTO{}, []CoverageAssetRefDTO{}, []CoverageAssetRefDTO{}
			for _, ref := range refs {
				dto := coverageAssetRefDTO(ref)
				switch ref.Kind {
				case "intent":
					intents = append(intents, dto)
				case "fact":
					facts = append(facts, dto)
				case "finding":
					findings = append(findings, dto)
				}
			}
			ctx := map[string]any{"asset_refs": map[string]any{"intents": intents, "facts": facts, "findings": findings}}
			if as := s.m.Assets(); as != nil {
				if ledger, lerr := as.CoverageLedger(taskID); lerr == nil {
					ctx["coverage_ledger"] = ledger
				}
				if routes, rerr := as.DB().ListRouteCatalog(taskID, 200); rerr == nil {
					ctx["route_catalog"] = routes
				}
				if completed, cerr := as.DB().ListCompletedActions(taskID, 25); cerr == nil {
					ctx["task_completed_actions"] = completed
				}
			}
			resp["asset_context"] = ctx
			resp["asset_id"] = assetID
		}
	}
	if nodeIDStr := strings.TrimSpace(r.URL.Query().Get("node_id")); nodeIDStr != "" {
		var nodeID int64
		_, _ = fmt.Sscan(nodeIDStr, &nodeID)
		if nodeID > 0 {
			ids, _ := t.Store.NodeAssetIDs(nodeID)
			resp["node_asset_ids"] = ids
			if as := s.m.Assets(); as != nil && len(ids) > 0 {
				assets, _ := as.GetByIDs(ids)
				resp["node_assets"] = assets
			}
		}
	}
	writeJSON(w, 200, resp)
}

func (s *Server) taskDualGraphTestAsset(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		AssetID int64 `json:"asset_id"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.AssetID <= 0 {
		writeErr(w, 400, "asset_id is required")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store unavailable")
		return
	}
	assets, err := as.GetByIDs([]int64{req.AssetID})
	if err != nil || len(assets) == 0 {
		writeErr(w, 404, "asset not found")
		return
	}
	a := assets[0]
	label := a.URL
	if label == "" {
		label = a.Domain
	}
	if label == "" {
		label = a.IP
	}
	if label == "" {
		label = fmt.Sprintf("asset #%d", a.ID)
	}
	summary := fmt.Sprintf("Test untouched asset %s: enumerate its exposed routes and verify authorization/input controls (serves the task goal)", label)
	assetKey := db.NormalizeCompletedAssetKey([]int64{req.AssetID}, "")
	payload := map[string]any{
		"summary":         summary,
		"asset_ids":       []int64{req.AssetID},
		"action_category": "verify",
		"asset_key":       assetKey,
		"dedup_key":       db.CompletedActionDedupKey(assetKey, "verify") + ":" + fmt.Sprint(req.AssetID),
		"source":          "dual_graph_untouched_asset",
	}
	id, err := t.Store.AddIntent(payload, 7, []int64{req.AssetID}, "operator")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	t.Notify()
	t.NotifyWorkers()
	writeJSON(w, 200, map[string]any{"intent_id": id, "asset_id": req.AssetID, "summary": summary})
}

var _ = json.Marshal
