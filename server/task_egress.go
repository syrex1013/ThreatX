package server

import (
	"encoding/json"
	"net/http"

	"github.com/syrex1013/ThreatX/egress"
)

// taskEgressGet returns the task's stored offensive egress route with secrets
// redacted. configured=false when no route is stored.
func (s *Server) taskEgressGet(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	rec, err := s.m.assets.GetTaskEgressRoute(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rec == nil || len(rec.Plan) == 0 {
		writeJSON(w, 200, map[string]any{"configured": false})
		return
	}
	plan, err := egress.UnmarshalStored(id, rec.Plan)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := plan.Redacted()
	out["configured"] = true
	if rec.UpdatedAt != "" {
		out["updated_at"] = rec.UpdatedAt
	}
	writeJSON(w, 200, out)
}

// taskEgressSet validates and persists a Clash/mihomo proxy pool and/or SSH
// jump chain for the task. Passwords are stored but never echoed.
func (s *Server) taskEgressSet(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	var req struct {
		Clash string `json:"clash"`
		Jump  string `json:"jump"`
		Mode  string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	mode := req.Mode
	if mode == "" {
		mode = "proxy"
	}
	plan := &egress.TaskRoutePlan{TaskID: id, ScopeTaskID: id, Mode: mode}
	if req.Clash != "" {
		entries, err := egress.ParseClashSubscription([]byte(req.Clash))
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		plan.Pool = entries
	}
	if req.Jump != "" {
		jumps, err := egress.ParseSSHJumpChain(req.Jump)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		plan.JumpHosts = jumps
	}
	if err := plan.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	raw, err := plan.MarshalStored()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.assets.SaveTaskEgressRoute(id, raw); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := plan.Redacted()
	out["configured"] = true
	writeJSON(w, 200, out)
}

func (s *Server) taskEgressClear(w http.ResponseWriter, r *http.Request) {
	id, ok := s.offensiveTaskID(w, r)
	if !ok {
		return
	}
	if err := s.m.assets.SaveTaskEgressRoute(id, nil); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"cleared": true})
}
