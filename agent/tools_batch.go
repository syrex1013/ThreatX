package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/probe"
)

// batchProbeTool runs a bounded, self-contained micro-probe batch (parameter
// mutations or identifier sweeps) in one tool call and returns only outlier
// clusters (grouped by status + body-length bucket + SimHash) plus compact
// deltas, avoiding one LLM round-trip per request.
func (t *ToolSet) batchProbeTool() actool.CoreTool {
	return writeTool("batch_probe",
		"Run a bounded micro-probe batch against one URL in a single call: mutate a query parameter (or {value} path placeholder) across up to 64 values, or sweep candidate IDs. Returns only outlier clusters grouped by status + body-length bucket + SimHash and compact deltas (status/size/JSON keys/latency) relative to a baseline — never raw bodies. Use for parameter mutation matrices and IDOR/ID sweeps instead of one probe per turn.",
		obj(map[string]any{
			"url":         str("target URL; may contain {value} placeholder for path/segment substitution"),
			"method":      str("HTTP method (default GET)"),
			"param":       str("query parameter name to mutate"),
			"values":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "candidate values/IDs to probe (max 64)"},
			"headers":     jsonobj("optional request headers"),
			"baseline":    str("optional baseline value for the same parameter (default empty)"),
			"concurrency": intp("parallel requests (default 8, max 16)"),
		}, "url", "values"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL         string            `json:"url"`
				Method      string            `json:"method"`
				Param       string            `json:"param"`
				Values      []string          `json:"values"`
				Headers     map[string]string `json:"headers"`
				Baseline    string            `json:"baseline"`
				Concurrency int               `json:"concurrency"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url is required"), nil
			}
			if len(a.Values) == 0 {
				return actool.Errorf("values is required"), nil
			}
			client := t.probeHTTPClient(ctx, "batch_probe")
			res, err := probe.BatchProbe(ctx, client, probe.BatchProbeRequest{
				URL: a.URL, Method: a.Method, Param: a.Param, Values: a.Values,
				Headers: a.Headers, Baseline: a.Baseline, Concurrency: a.Concurrency,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(res.Clusters) > 0 && t.ts != nil && t.ownerNode > 0 {
				delta := res.Clusters[0].Delta
				summary := fmt.Sprintf("Batch probe %s param=%s: %d outlier cluster(s) from %d values; first: status=%d size=%d count=%d %s",
					a.URL, a.Param, len(res.Clusters), res.Total, res.Clusters[0].Status, res.Clusters[0].Size, res.Clusters[0].Count, delta)
				payload := map[string]any{
					"subtype": "response_delta", "summary": summary, "delta": delta,
					"source": "tool_output", "confidence": "observed",
					"probe": map[string]any{"url": a.URL, "param": a.Param, "clusters": res.Clusters, "baseline": res.Baseline},
				}
				if id, ferr := t.ts.AddNode(db.KindFact, payload, 0, "confirmed", t.worker, nil); ferr == nil && id > 0 {
					_ = t.ts.Link(t.ownerNode, db.RelYields, id)
				}
			}
			return jsonResult(res)
		})
}
