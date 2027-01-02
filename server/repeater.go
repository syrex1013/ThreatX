package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/egress"
	"github.com/syrex1013/ThreatX/evidence"
	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/traffic"
)

const (
	maxRepeaterBodyBytes = 8 << 20
	maxRepeaterNoteRunes = 2000
)

func (s *Server) registerRepeaterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/tasks/{id}/repeater/send", s.repeaterSend)
	mux.HandleFunc("POST /api/tasks/{id}/repeater/hand-to-worker", s.repeaterHandToWorker)
}

func (s *Server) repeaterTask(w http.ResponseWriter, r *http.Request) (*Task, int64, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, 0, false
	}
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad task id")
		return nil, 0, false
	}
	t, ok := s.m.Task(idStr)
	if !ok {
		writeErr(w, 404, "task not found")
		return nil, 0, false
	}
	return t, id, true
}

// repeaterScope checks the task host scope + target gate; returns a scoped ctx.
func (s *Server) repeaterScope(w http.ResponseWriter, r *http.Request, t *Task, rawURL string) (context.Context, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		writeErr(w, 400, "url must be an absolute http(s) URL")
		return r.Context(), false
	}
	if !taskMatchesHost(s.m, t, u.Hostname()) {
		writeErr(w, 403, "target host is outside this task's scope: "+u.Hostname())
		return r.Context(), false
	}
	ctx := intercept.WithTargetScope(r.Context(), t.targetScope(intercept.DefaultTargetWaitBound))
	if res := intercept.GateRenderedURL(ctx, "repeater", rawURL); res.Code != "" {
		writeErr(w, 403, "target gate refused request: "+res.Code)
		return ctx, false
	}
	return ctx, true
}

func (s *Server) repeaterSend(w http.ResponseWriter, r *http.Request) {
	t, taskID, ok := s.repeaterTask(w, r)
	if !ok {
		return
	}
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic capture/replay disabled")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRepeaterBodyBytes*2)
	var req struct {
		Method            string                 `json:"method"`
		URL               string                 `json:"url"`
		Headers           []traffic.ReplayHeader `json:"headers"`
		Body              string                 `json:"body"`
		BodyBase64        bool                   `json:"body_base64"`
		Role              string                 `json:"role"`
		OriginalTrafficID string                 `json:"original_traffic_id"`
		ApplyRules        bool                   `json:"apply_rules"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, 413, "repeater request too large")
			return
		}
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.URL) == "" {
		writeErr(w, 400, "url is required")
		return
	}
	ctx, ok := s.repeaterScope(w, r, t, req.URL)
	if !ok {
		return
	}
	payload := []byte(req.Body)
	if req.BodyBase64 {
		decoded, err := base64.StdEncoding.DecodeString(req.Body)
		if err != nil {
			writeErr(w, 400, "body is not valid base64: "+err.Error())
			return
		}
		payload = decoded
	}
	if len(payload) > maxRepeaterBodyBytes {
		writeErr(w, 413, "repeater body too large")
		return
	}
	if u, err := url.Parse(req.URL); err == nil && u.Hostname() != "" {
		_ = egress.Wait(ctx, strings.ToLower(u.Hostname()))
	}
	rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	res, err := tr.Replay(rctx, traffic.ReplayRequest{
		Method: req.Method, URL: req.URL, Headers: req.Headers, Body: payload,
		ApplyRules: req.ApplyRules, TaskID: taskID, Role: strings.TrimSpace(req.Role),
	})
	switch {
	case errors.Is(err, traffic.ErrReplayTooLarge):
		writeErr(w, 413, err.Error())
		return
	case errors.Is(err, traffic.ErrReplayInvalid):
		writeErr(w, 400, err.Error())
		return
	case errors.Is(err, context.DeadlineExceeded):
		writeErr(w, 504, "repeater timed out")
		return
	case err != nil:
		writeErr(w, 502, err.Error())
		return
	}
	var diff *evidence.DiffResult
	if origID := strings.TrimSpace(req.OriginalTrafficID); origID != "" {
		if _, origResp, gerr := tr.Get(origID); gerr == nil {
			if before, berr := evidence.ParseHTTPResponse([]byte(origResp)); berr == nil {
				if after, aerr := evidence.ParseHTTPResponse([]byte(res.Raw)); aerr == nil {
					d := evidence.DiffResponses(before, after)
					diff = &d
				}
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"status": res.Status, "headers": res.Headers, "raw": res.Raw, "duration_ms": res.DurationMS,
		"truncated": res.Truncated, "recorded": res.Recorded, "traffic_id": res.TrafficID,
		"role": req.Role, "diff": diff,
	})
}

func (s *Server) repeaterHandToWorker(w http.ResponseWriter, r *http.Request) {
	t, taskID, ok := s.repeaterTask(w, r)
	if !ok {
		return
	}
	var req struct {
		TrafficID string `json:"traffic_id"`
		Note      string `json:"note"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.TrafficID = strings.TrimSpace(req.TrafficID)
	req.Note = strings.TrimSpace(req.Note)
	if req.TrafficID == "" {
		writeErr(w, 400, "traffic_id is required")
		return
	}
	if len([]rune(req.Note)) > maxRepeaterNoteRunes {
		writeErr(w, 400, fmt.Sprintf("note is limited to %d characters", maxRepeaterNoteRunes))
		return
	}
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic capture/replay disabled")
		return
	}
	meta, err := tr.Meta(req.TrafficID)
	if err != nil {
		writeErr(w, 404, "traffic record not found")
		return
	}
	summary := "Verify repeater-captured exchange " + req.TrafficID
	if meta.Method != "" && meta.URL != "" {
		summary += " (" + meta.Method + " " + meta.URL + ")"
	}
	if req.Note != "" {
		summary += ": " + req.Note
	}
	summary += " (serves the task goal)"
	assetKey := db.NormalizeCompletedAssetKey(nil, meta.URL)
	payload := map[string]any{
		"summary":         summary,
		"task_id":         taskID,
		"source":          "repeater",
		"traffic_id":      req.TrafficID,
		"traffic_refs":    []string{req.TrafficID},
		"note":            req.Note,
		"url":             meta.URL,
		"method":          meta.Method,
		"action_category": "verify",
		"asset_key":       assetKey,
		"dedup_key":       db.CompletedActionDedupKey(assetKey, "verify") + ":" + req.TrafficID,
	}
	id, err := t.Store.AddIntent(payload, 8, nil, "repeater")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	t.Notify()
	t.NotifyWorkers()
	writeJSON(w, 200, map[string]any{"intent_id": id, "traffic_id": req.TrafficID, "summary": summary})
}

// repeaterHeadersSorted is a deterministic helper used by tests/UI.
func repeaterHeadersSorted(headers []traffic.ReplayHeader) []traffic.ReplayHeader {
	out := append([]traffic.ReplayHeader(nil), headers...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
