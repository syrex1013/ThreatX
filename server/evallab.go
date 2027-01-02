package server

import (
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// registerEvalRoutes exposes the prompt/skill evaluation lab.
func (s *Server) registerEvalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/eval/runs", s.listEvalRuns)
	mux.HandleFunc("POST /api/eval/runs", s.createEvalRun)
}

func (s *Server) listEvalRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := pg.ListEvalRuns(strings.TrimSpace(r.URL.Query().Get("suite")), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

func evalScore(raw json.RawMessage) float64 {
	var m db.EvalMetrics
	if json.Unmarshal(raw, &m) == nil {
		return m.Score
	}
	return 0
}

// createEvalRun records an evaluation result for a prompt/skill candidate,
// compares it against a baseline (explicit or the latest run of the suite), and
// optionally rolls the agent's prompt back to the baseline version on regression.
func (s *Server) createEvalRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Suite         string          `json:"suite"`
		Name          string          `json:"name"`
		AgentKey      string          `json:"agent_key"`
		PromptVersion string          `json:"prompt_version"`
		Model         string          `json:"model"`
		BaselineID    *int64          `json:"baseline_id"`
		AutoRollback  bool            `json:"auto_rollback"`
		Samples       []db.EvalSample `json:"samples"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	req.Suite = strings.TrimSpace(req.Suite)
	if req.Suite == "" {
		writeErr(w, 400, "suite is required")
		return
	}
	if len(req.Samples) == 0 {
		writeErr(w, 400, "samples are required")
		return
	}
	if len(req.Samples) > 10000 {
		writeErr(w, 400, "too many samples (max 10000)")
		return
	}
	metrics := db.ComputeEvalMetrics(req.Samples)
	rawSamples, _ := json.Marshal(req.Samples)
	rawMetrics, _ := json.Marshal(metrics)
	var baseline *db.EvalRun
	if req.BaselineID != nil && *req.BaselineID > 0 {
		runs, err := pg.ListEvalRuns(req.Suite, 200)
		if err == nil {
			for i := range runs {
				if runs[i].ID == *req.BaselineID {
					baseline = &runs[i]
					break
				}
			}
		}
		if baseline == nil {
			writeErr(w, 404, "baseline run not found in this suite")
			return
		}
	} else {
		var err error
		baseline, err = pg.LatestEvalRun(req.Suite, req.Model, 0)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	verdict := "neutral"
	if baseline != nil {
		delta := metrics.Score - evalScore(baseline.Metrics)
		const threshold = 0.02
		switch {
		case delta < -threshold:
			verdict = "regressed"
		case delta > threshold:
			verdict = "improved"
		}
	}
	var baseID *int64
	if baseline != nil {
		id := baseline.ID
		baseID = &id
	}
	run, err := pg.SaveEvalRun(&db.EvalRun{
		Suite: req.Suite, Name: strings.TrimSpace(req.Name), AgentKey: strings.TrimSpace(req.AgentKey),
		PromptVersion: strings.TrimSpace(req.PromptVersion), Model: strings.TrimSpace(req.Model),
		Samples: rawSamples, Metrics: rawMetrics, BaselineID: baseID, Verdict: verdict,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	rolledBack := false
	rollbackNote := ""
	if verdict == "regressed" && req.AutoRollback && req.AgentKey != "" && baseline != nil &&
		baseline.PromptVersion != "" && baseline.PromptVersion != req.PromptVersion {
		ver, perr := strconv.Atoi(strings.TrimSpace(baseline.PromptVersion))
		if perr != nil {
			rollbackNote = "baseline prompt_version is not numeric: " + baseline.PromptVersion
		} else if agent, aerr := pg.GetAgentByKey(req.AgentKey); aerr != nil || agent == nil {
			rollbackNote = "agent not found for rollback: " + req.AgentKey
		} else if ok, rerr := pg.ActivatePromptVersion(agent.ID, ver); rerr != nil {
			rollbackNote = "rollback failed: " + rerr.Error()
		} else if !ok {
			rollbackNote = "baseline prompt version " + baseline.PromptVersion + " not found"
		} else {
			rolledBack = true
			s.auditEvent("eval-lab", "admin", "prompt.rollback", req.AgentKey, map[string]any{
				"agent_key": req.AgentKey, "from_version": req.PromptVersion, "to_version": baseline.PromptVersion, "eval_run_id": run.ID,
			})
		}
	}
	s.auditRequest(r, "eval.run", req.Suite, map[string]any{"verdict": verdict, "score": metrics.Score, "rollback": rolledBack})
	writeJSON(w, 200, map[string]any{
		"run": run, "metrics": metrics, "verdict": verdict,
		"baseline_id": baseID, "rolled_back": rolledBack, "rollback_note": rollbackNote,
	})
}

var _ = math.Round
