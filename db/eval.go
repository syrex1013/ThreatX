package db

import (
	"encoding/json"
	"time"
)

// EvalSample is one judged case in a prompt/skill evaluation run.
type EvalSample struct {
	Case     string  `json:"case"`
	Expected bool    `json:"expected"`
	Detected bool    `json:"detected"`
	Verified bool    `json:"verified"`
	Score    float64 `json:"score,omitempty"`
	Tokens   int     `json:"tokens,omitempty"`
	CostEur  float64 `json:"cost_eur,omitempty"`
	Notes    string  `json:"notes,omitempty"`
}

// EvalMetrics summarizes a sample set.
type EvalMetrics struct {
	Samples     int     `json:"samples"`
	TP          int     `json:"tp"`
	FP          int     `json:"fp"`
	FN          int     `json:"fn"`
	TN          int     `json:"tn"`
	Precision   float64 `json:"precision"`
	Recall      float64 `json:"recall"`
	F1          float64 `json:"f1"`
	PassRate    float64 `json:"pass_rate"`
	VerifyRate  float64 `json:"verify_rate"`
	TotalTokens int     `json:"total_tokens"`
	CostEur     float64 `json:"cost_eur"`
	Score       float64 `json:"score"`
}

// ComputeEvalMetrics derives precision/recall/F1/verify-rate and a composite
// score (0.5*F1 + 0.3*verifyRate + 0.2*passRate) from samples.
func ComputeEvalMetrics(samples []EvalSample) EvalMetrics {
	m := EvalMetrics{Samples: len(samples)}
	if len(samples) == 0 {
		return m
	}
	passed, detected := 0, 0
	for _, s := range samples {
		switch {
		case s.Expected && s.Detected:
			m.TP++
		case !s.Expected && s.Detected:
			m.FP++
		case s.Expected && !s.Detected:
			m.FN++
		default:
			m.TN++
		}
		if s.Detected {
			detected++
		}
		if s.Detected == s.Expected {
			passed++
		}
		if s.Verified {
			m.VerifyRate++
		}
		m.TotalTokens += s.Tokens
		m.CostEur += s.CostEur
	}
	m.Precision = ratio(m.TP, m.TP+m.FP)
	m.Recall = ratio(m.TP, m.TP+m.FN)
	if m.Precision+m.Recall > 0 {
		m.F1 = 2 * m.Precision * m.Recall / (m.Precision + m.Recall)
	}
	m.PassRate = ratio(passed, len(samples))
	m.VerifyRate = ratio(int(m.VerifyRate), detected)
	m.Score = 0.5*m.F1 + 0.3*m.VerifyRate + 0.2*m.PassRate
	return m
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

// EvalRun is one stored evaluation run.
type EvalRun struct {
	ID            int64           `json:"id"`
	Suite         string          `json:"suite"`
	Name          string          `json:"name"`
	AgentKey      string          `json:"agent_key"`
	PromptVersion string          `json:"prompt_version"`
	Model         string          `json:"model"`
	Samples       json.RawMessage `json:"samples"`
	Metrics       json.RawMessage `json:"metrics"`
	BaselineID    *int64          `json:"baseline_id,omitempty"`
	Verdict       string          `json:"verdict"`
	CreatedAt     time.Time       `json:"created_at"`
}

func (d *DB) SaveEvalRun(run *EvalRun) (*EvalRun, error) {
	rawSamples, _ := json.Marshal(json.RawMessage(run.Samples))
	if len(run.Samples) == 0 {
		rawSamples = []byte("[]")
	}
	rawMetrics, _ := json.Marshal(json.RawMessage(run.Metrics))
	if len(run.Metrics) == 0 {
		rawMetrics = []byte("{}")
	}
	var out EvalRun
	err := d.QueryRow(`INSERT INTO eval_runs(suite, name, agent_key, prompt_version, model, samples, metrics, baseline_id, verdict)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING id, suite, name, agent_key, prompt_version, model, samples, metrics, baseline_id, verdict, created_at`,
		run.Suite, run.Name, run.AgentKey, run.PromptVersion, run.Model, rawSamples, rawMetrics, run.BaselineID, run.Verdict).
		Scan(&out.ID, &out.Suite, &out.Name, &out.AgentKey, &out.PromptVersion, &out.Model, &out.Samples, &out.Metrics, &out.BaselineID, &out.Verdict, &out.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (d *DB) ListEvalRuns(suite string, limit int) ([]EvalRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`SELECT id, suite, name, agent_key, prompt_version, model, samples, metrics, baseline_id, verdict, created_at
		FROM eval_runs WHERE ($1='' OR suite=$1) ORDER BY id DESC LIMIT $2`, suite, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EvalRun{}
	for rows.Next() {
		var r EvalRun
		if err := rows.Scan(&r.ID, &r.Suite, &r.Name, &r.AgentKey, &r.PromptVersion, &r.Model, &r.Samples, &r.Metrics, &r.BaselineID, &r.Verdict, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) LatestEvalRun(suite, model string, excludeID int64) (*EvalRun, error) {
	var r EvalRun
	err := d.QueryRow(`SELECT id, suite, name, agent_key, prompt_version, model, samples, metrics, baseline_id, verdict, created_at
		FROM eval_runs WHERE suite=$1 AND ($2='' OR model=$2) AND id<>$3 ORDER BY id DESC LIMIT 1`, suite, model, excludeID).
		Scan(&r.ID, &r.Suite, &r.Name, &r.AgentKey, &r.PromptVersion, &r.Model, &r.Samples, &r.Metrics, &r.BaselineID, &r.Verdict, &r.CreatedAt)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return nil, nil
		}
		return nil, err
	}
	return &r, nil
}
