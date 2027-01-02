package agent

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/egress"
	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/probe"
	"github.com/syrex1013/ThreatX/traffic"
)

func parseCapturedRequest(raw string) (method string, headers map[string]string, body []byte) {
	headers = map[string]string{}
	head, rest, _ := strings.Cut(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) > 0 {
		if parts := strings.Fields(lines[0]); len(parts) >= 1 {
			method = parts[0]
		}
	}
	for _, line := range lines[1:] {
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		headers[strings.TrimSpace(name)] = strings.TrimSpace(val)
	}
	body = []byte(rest)
	return method, headers, body
}

func (t *ToolSet) diffIdentityTool() actool.CoreTool {
	return writeTool("diff_identity",
		"Deterministic cross-role access-control differ. Replays a captured traffic_id (or a structured request) under every role handle in the RAM SessionVault plus unauth, captures bound traffic_refs, normalizes volatile fields and returns status_matrix, JSON similarity, sensitive-field overlap, and a verdict: likely_idor_bola | likely_missing_auth | likely_priv_esc | properly_isolated | inconclusive. Results are logged to task_auth_checks. Raw cookies/tokens never leave the vault.",
		obj(map[string]any{
			"traffic_id":        str("captured exchange id to replay (preferred)"),
			"method":            str("HTTP method for structured request"),
			"url":               str("URL for structured request"),
			"headers":           jsonobj("optional headers object for structured request"),
			"body":              str("optional request body"),
			"roles":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "role handles (default: live SessionVault roles + unauth)"},
			"object_owner_role": str("optional role that owns the object (e.g. userA)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TrafficID       string            `json:"traffic_id"`
				Method          string            `json:"method"`
				URL             string            `json:"url"`
				Headers         map[string]string `json:"headers"`
				Body            string            `json:"body"`
				Roles           []string          `json:"roles"`
				ObjectOwnerRole string            `json:"object_owner_role"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if t.traffic == nil {
				return actool.Errorf("diff_identity requires the traffic capture/replay store"), nil
			}
			method, rawURL, headers, body := strings.TrimSpace(a.Method), strings.TrimSpace(a.URL), a.Headers, []byte(a.Body)
			if strings.TrimSpace(a.TrafficID) != "" {
				id := strings.TrimSpace(a.TrafficID)
				if meta, err := t.traffic.Meta(id); err == nil {
					if method == "" {
						method = meta.Method
					}
					if rawURL == "" {
						rawURL = meta.URL
					}
				}
				reqText, _, err := t.traffic.Get(id)
				if err != nil {
					return actool.Errorf("traffic_id read failed: " + err.Error()), nil
				}
				m, h, b := parseCapturedRequest(reqText)
				if method == "" {
					method = m
				}
				if len(headers) == 0 {
					headers = h
				}
				if len(body) == 0 && len(b) > 0 {
					body = b
				}
			}
			if rawURL == "" {
				return actool.Errorf("traffic_id or url is required"), nil
			}
			if method == "" {
				method = "GET"
			}
			u, err := url.Parse(rawURL)
			if err != nil || u.Scheme == "" || u.Host == "" {
				return actool.Errorf("url must be absolute http(s)"), nil
			}
			// Every active HTTP check routes through the scope/target gate + pacing.
			if res := intercept.GateRenderedURL(ctx, "diff_identity", rawURL); res.Code != "" {
				return actool.Errorf("scope/target gate refused " + rawURL + ": " + res.Code), nil
			}
			roles := make([]string, 0, len(a.Roles)+2)
			seenRole := map[string]bool{}
			for _, r := range a.Roles {
				r = strings.TrimSpace(r)
				if r != "" && !seenRole[r] {
					seenRole[r] = true
					roles = append(roles, r)
				}
			}
			if len(roles) == 0 {
				if t.sessionVault != nil && t.taskID > 0 {
					for _, r := range t.sessionVault.Roles(t.taskID) {
						if !seenRole[r] {
							seenRole[r] = true
							roles = append(roles, r)
						}
					}
				}
				if !seenRole["unauth"] {
					roles = append(roles, "unauth")
				}
			}
			// Role replays inject their own credentials; never forward captured auth headers.
			stripped := map[string]string{}
			for k, v := range headers {
				lk := strings.ToLower(k)
				if lk == "cookie" || lk == "authorization" || lk == "host" || lk == "content-length" || lk == "connection" {
					continue
				}
				stripped[k] = v
			}
			sort.Strings(roles)
			replayer := func(callCtx context.Context, role string, req probe.IdentityReplayRequest) (probe.IdentityRoleResponse, error) {
				_ = egress.Wait(callCtx, strings.ToLower(u.Hostname()))
				rh := make([]traffic.ReplayHeader, 0, len(req.Headers))
				keys := make([]string, 0, len(req.Headers))
				for k := range req.Headers {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					rh = append(rh, traffic.ReplayHeader{Name: k, Value: req.Headers[k]})
				}
				rr := traffic.ReplayRequest{Method: req.Method, URL: req.URL, Headers: rh, Body: req.Body, TaskID: t.taskID}
				if role != "unauth" {
					rr.Role = role
				}
				out, err := t.traffic.Replay(callCtx, rr)
				if err != nil {
					return probe.IdentityRoleResponse{Role: role, Error: err.Error()}, err
				}
				respBody := ""
				if i := strings.Index(out.Raw, "\n\n"); i >= 0 {
					respBody = out.Raw[i+2:]
				}
				return probe.IdentityRoleResponse{Role: role, Status: out.Status, Body: respBody, TrafficRef: out.TrafficID, DurationMS: out.DurationMS}, nil
			}
			diff := probe.DiffIdentity(ctx, replayer, probe.DiffIdentityInput{
				Method: method, URL: rawURL, Headers: stripped, Body: body, Roles: roles, ObjectOwnerRole: a.ObjectOwnerRole,
			})
			// Auto-log each role observation into task_auth_checks.
			if t.as != nil && t.taskID > 0 {
				pg := t.as.DB()
				for _, role := range diff.Roles {
					resp := diff.Responses[role]
					outcome := "error"
					switch {
					case resp.Status >= 200 && resp.Status < 300:
						outcome = "allowed"
					case resp.Status == 401 || resp.Status == 403:
						outcome = "denied"
					}
					_ = pg.RecordAuthCheck(t.taskID, db.AuthCheck{RoleLabel: role, Method: method, URL: rawURL, Status: resp.Status, Outcome: outcome})
				}
			}
			return jsonResult(diff)
		})
}
