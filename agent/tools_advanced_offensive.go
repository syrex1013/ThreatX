package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/syrex1013/ThreatX/db"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/chains"
	"github.com/syrex1013/ThreatX/cloudpivot"
	"github.com/syrex1013/ThreatX/evaloop"
	"github.com/syrex1013/ThreatX/evidence"
	"github.com/syrex1013/ThreatX/identity"
	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/mobile/deep"
	"github.com/syrex1013/ThreatX/nuclei"
	"github.com/syrex1013/ThreatX/probe"
	"github.com/syrex1013/ThreatX/report"
	"github.com/syrex1013/ThreatX/swarm"
	"github.com/syrex1013/ThreatX/traffic"
	"github.com/syrex1013/ThreatX/web3inv"
)

// AdvancedOffensiveTools returns the advanced-suite tools shared by planner,
// worker and main agents.
func (t *ToolSet) AdvancedOffensiveTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.chainPlanTool(), t.nucleiScanTool(), t.diffFindingTool(),
		t.graphqlScanTool(), t.wsProbeTool(), t.http2ProbeTool(), t.grpcWebProbeTool(),
		t.aiRedTeamTool(), t.cloudPivotTool(), t.identityAuditTool(), t.web3InvariantTool(),
		t.adaptiveFetchTool(), t.swarmControlTool(), t.mobileDeepTool(),
		t.reportAssistantTool(), t.surfaceSchemaTool(),
	}
}

func (t *ToolSet) chainPlanTool() actool.CoreTool {
	return writeTool("chain_plan",
		"Exploit-chain synthesis and verification. Plan builds executable exploit chains (SQLi→creds→auth, IDOR→bulk exfil, SSRF→cloud metadata→lateral, upload/RCE→lateral, XSS→ATO, auth/token→admin) from findings with generated next-step probes. Verify runs each generated probe through the scope-gated client and marks steps/chains verified with HTTP evidence.",
		obj(map[string]any{
			"action":   map[string]any{"type": "string", "enum": []string{"plan", "verify"}, "description": "operation"},
			"findings": map[string]any{"type": "array", "description": "findings: [{id,name,vuln_class,severity,summary,evidence,asset_url,status,verified}]"},
			"chains":   map[string]any{"type": "array", "description": "optional chains for verify; when omitted chains are synthesized from findings"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action   string           `json:"action"`
				Findings []chains.Finding `json:"findings"`
				Chains   []chains.Chain   `json:"chains"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.ToLower(a.Action) == "verify" {
				cs := a.Chains
				if len(cs) == 0 {
					cs = chains.Synthesize(a.Findings)
				}
				client := t.probeHTTPClient(ctx, "chain_plan")
				out := make([]chains.Chain, 0, len(cs))
				for _, c := range cs {
					vc, err := chains.Verify(ctx, client, c)
					if err != nil {
						return actool.Errorf(err.Error()), nil
					}
					out = append(out, vc)
				}
				return jsonResult(map[string]any{"chains": out})
			}
			cs := chains.Synthesize(a.Findings)
			if t.ts != nil && t.taskID > 0 {
				pg := t.ts.DB()
				for i := range cs {
					steps := make([]db.ChainStepState, 0, len(cs[i].Steps))
					for _, st := range cs[i].Steps {
						step := db.ChainStepState{Index: st.Index, Action: st.Action, FindingID: st.FindingID, Status: st.Status}
						if step.Status == "" {
							step.Status = "pending"
						}
						if st.Probe != nil {
							if raw, err := json.Marshal(st.Probe); err == nil {
								step.Probe = raw
							}
						}
						steps = append(steps, step)
					}
					if run, err := pg.CreateChainRun(t.taskID, cs[i].ID, cs[i].Name, cs[i].Summary, cs[i].Severity, steps); err == nil && run != nil {
						cs[i].RunID = run.ID
					}
				}
			}
			return jsonResult(map[string]any{"chains": cs})
		})
}

func (t *ToolSet) nucleiScanTool() actool.CoreTool {
	return writeTool("nuclei_scan",
		"Nuclei-compatible n-day template engine (safe read-only HTTP templates). Actions: run executes inline YAML, template_path, or built-in CVE templates against a URL; generate builds a template from captured request/response; match_cve selects templates for a CVE; list shows built-in or path templates.",
		obj(map[string]any{
			"action":        map[string]any{"type": "string", "enum": []string{"run", "generate", "match_cve", "list"}, "description": "operation"},
			"url":           str("target URL for run/generate"),
			"template":      str("inline Nuclei YAML template"),
			"template_path": str("template file or directory"),
			"cve":           str("CVE id for match_cve/template filtering"),
			"method":        str("HTTP method for generate"),
			"headers":       map[string]any{"type": "object", "description": "headers for generate"},
			"body":          str("request body for generate"),
			"status":        map[string]any{"type": "number", "description": "captured status for generate"},
			"keyword":       str("body keyword matcher for generate"),
			"name":          str("template name for generate"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action       string            `json:"action"`
				URL          string            `json:"url"`
				Template     string            `json:"template"`
				TemplatePath string            `json:"template_path"`
				CVE          string            `json:"cve"`
				Method       string            `json:"method"`
				Headers      map[string]string `json:"headers"`
				Body         string            `json:"body"`
				Status       int               `json:"status"`
				Keyword      string            `json:"keyword"`
				Name         string            `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			loadTemplates := func() ([]*nuclei.Template, []error) {
				if strings.TrimSpace(a.TemplatePath) != "" {
					return nuclei.LoadPath(a.TemplatePath)
				}
				return nuclei.DefaultTemplates(), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "list":
				ts, errs := loadTemplates()
				return jsonResult(map[string]any{"templates": summarizeNuclei(ts), "errors": errStrings(errs)})
			case "match_cve":
				ts, errs := loadTemplates()
				if strings.TrimSpace(a.CVE) == "" {
					return actool.Errorf("cve is required"), nil
				}
				return jsonResult(map[string]any{"cve": a.CVE, "templates": summarizeNuclei(nuclei.MatchCVE(ts, a.CVE)), "errors": errStrings(errs)})
			case "generate":
				tpl, raw, err := nuclei.GenerateFromCaptured(a.Method, a.URL, a.Headers, a.Body, a.Status, a.Keyword, a.Name)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"template": tpl, "yaml": string(raw)})
			case "run", "":
				if strings.TrimSpace(a.URL) == "" {
					return actool.Errorf("url is required"), nil
				}
				var templates []*nuclei.Template
				if strings.TrimSpace(a.Template) != "" {
					tpl, err := nuclei.Parse([]byte(a.Template))
					if err != nil {
						return actool.Errorf(err.Error()), nil
					}
					templates = []*nuclei.Template{tpl}
				} else {
					ts, errs := loadTemplates()
					if len(errs) > 0 && len(ts) == 0 {
						return actool.Errorf(errStrings(errs)[0]), nil
					}
					if strings.TrimSpace(a.CVE) != "" {
						ts = nuclei.MatchCVE(ts, a.CVE)
					}
					templates = ts
				}
				if len(templates) == 0 {
					return jsonResult(map[string]any{"results": []nuclei.Result{}, "note": "no matching templates"})
				}
				client := t.probeHTTPClient(ctx, "nuclei_scan")
				var results []nuclei.Result
				for _, tpl := range templates {
					results = append(results, nuclei.Run(ctx, client, tpl, a.URL, nil)...)
				}
				return jsonResult(map[string]any{"results": results, "matched": countMatched(results)})
			default:
				return actool.Errorf("unknown action " + a.Action), nil
			}
		})
}

func summarizeNuclei(ts []*nuclei.Template) []map[string]any {
	out := make([]map[string]any, 0, len(ts))
	for _, tpl := range ts {
		out = append(out, map[string]any{"id": tpl.ID, "name": tpl.Info.Name, "severity": tpl.Info.Severity, "tags": []string(tpl.Info.Tags), "requests": len(tpl.HTTP)})
	}
	return out
}
func errStrings(errs []error) []string {
	out := make([]string, 0, len(errs))
	for _, e := range errs {
		if e != nil {
			out = append(out, e.Error())
		}
	}
	return out
}
func countMatched(rs []nuclei.Result) int {
	n := 0
	for _, r := range rs {
		if r.Matched {
			n++
		}
	}
	return n
}

func (t *ToolSet) diffFindingTool() actool.CoreTool {
	return writeTool("diff_finding",
		"Compare vulnerable vs fixed HTTP responses for retest verification: status, headers, body similarity, added/removed lines and unified diff. Accepts inline response snapshots ({status,headers,body}) or URLs fetched through the scope-gated client.",
		obj(map[string]any{
			"before":     map[string]any{"type": "object", "description": "before snapshot {status,headers,body}"},
			"after":      map[string]any{"type": "object", "description": "after snapshot {status,headers,body}"},
			"before_url": str("optional URL to fetch before response"),
			"after_url":  str("optional URL to fetch after response"),
			"headers":    map[string]any{"type": "object", "description": "headers for URL fetches"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Before    *evidence.ResponseSnapshot `json:"before"`
				After     *evidence.ResponseSnapshot `json:"after"`
				BeforeURL string                     `json:"before_url"`
				AfterURL  string                     `json:"after_url"`
				Headers   map[string]string          `json:"headers"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			client := t.probeHTTPClient(ctx, "diff_finding")
			fetch := func(u string) (*evidence.ResponseSnapshot, error) {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
				if err != nil {
					return nil, err
				}
				for k, v := range a.Headers {
					req.Header.Set(k, v)
				}
				resp, err := client.Do(req)
				if err != nil {
					return nil, err
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
				hdrs := map[string][]string{}
				for k, vs := range resp.Header {
					hdrs[k] = append([]string(nil), vs...)
				}
				return &evidence.ResponseSnapshot{Status: resp.StatusCode, Headers: hdrs, Body: string(b)}, nil
			}
			before, after := a.Before, a.After
			var err error
			if before == nil && a.BeforeURL != "" {
				before, err = fetch(a.BeforeURL)
				if err != nil {
					return actool.Errorf("fetch before: " + err.Error()), nil
				}
			}
			if after == nil && a.AfterURL != "" {
				after, err = fetch(a.AfterURL)
				if err != nil {
					return actool.Errorf("fetch after: " + err.Error()), nil
				}
			}
			if before == nil || after == nil {
				return actool.Errorf("both before and after snapshots or URLs are required"), nil
			}
			return jsonResult(evidence.DiffResponses(*before, *after))
		})
}

func (t *ToolSet) graphqlScanTool() actool.CoreTool {
	return writeTool("graphql_scan",
		"Schema-aware GraphQL probe: runs introspection, lists queries/mutations/sensitive fields, detects exposed mutations/sensitive schema fields and can execute argument-free read-only query fields for authz/error checks.",
		obj(map[string]any{
			"url":      str("GraphQL endpoint URL"),
			"headers":  map[string]any{"type": "object", "description": "request headers"},
			"execute":  map[string]any{"type": "boolean", "description": "execute minimal read-only test queries"},
			"endpoint": str("alias for url"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL      string            `json:"url"`
				Endpoint string            `json:"endpoint"`
				Headers  map[string]string `json:"headers"`
				Execute  bool              `json:"execute"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			u := a.URL
			if u == "" {
				u = a.Endpoint
			}
			if u == "" {
				return actool.Errorf("url is required"), nil
			}
			res := probe.GraphQLProbe(ctx, t.probeHTTPClient(ctx, "graphql_scan"), u, a.Headers, a.Execute)
			if res.Error != "" {
				return actool.Errorf(res.Error), nil
			}
			return jsonResult(res)
		})
}

func (t *ToolSet) wsProbeTool() actool.CoreTool {
	return writeTool("ws_probe",
		"WebSocket message-level probe: perform upgrade, send text payloads, collect frames for a bounded window and report status/messages/findings.",
		obj(map[string]any{
			"url":      str("ws:// or wss:// URL"),
			"headers":  map[string]any{"type": "object", "description": "handshake headers"},
			"messages": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "messages to send"},
			"wait_ms":  map[string]any{"type": "number", "description": "read window per message (ms)"},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL      string            `json:"url"`
				Headers  map[string]string `json:"headers"`
				Messages []string          `json:"messages"`
				WaitMS   int               `json:"wait_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.URL == "" {
				return actool.Errorf("url is required"), nil
			}
			_, scoped := intercept.TargetScopeFromContext(ctx)
			dial := t.probeBaseDial(ctx, "ws_probe", scoped)
			res := probe.WebSocketProbe(ctx, dial, a.URL, a.Headers, a.Messages, time.Duration(a.WaitMS)*time.Millisecond)
			if res.Error != "" && !res.Connected {
				return actool.Errorf(res.Error), nil
			}
			return jsonResult(res)
		})
}

func (t *ToolSet) http2ProbeTool() actool.CoreTool {
	return writeTool("http2_probe",
		"HTTP/2 and HTTP/3 coverage probe: reports ALPN HTTP/2 negotiation, h2c upgrade/prior-knowledge support, duplicate/conflicting header anomalies and Alt-Svc h3 advertisement.",
		obj(map[string]any{"url": str("http(s) URL")}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.URL == "" {
				return actool.Errorf("url is required"), nil
			}
			_, scoped := intercept.TargetScopeFromContext(ctx)
			res := probe.HTTP2Probe(ctx, t.probeHTTPClient(ctx, "http2_probe"), t.probeBaseDial(ctx, "http2_probe", scoped), a.URL)
			if res.Error != "" {
				return actool.Errorf(res.Error), nil
			}
			return jsonResult(res)
		})
}

func (t *ToolSet) grpcWebProbeTool() actool.CoreTool {
	return writeTool("grpc_web_probe",
		"gRPC-Web reflection/health probe: sends a gRPC-Web ServerReflection list_services frame and reports grpc-web support, status, reflected services and response preview.",
		obj(map[string]any{
			"url":     str("gRPC-Web method endpoint URL"),
			"headers": map[string]any{"type": "object", "description": "request headers"},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL     string            `json:"url"`
				Headers map[string]string `json:"headers"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.URL == "" {
				return actool.Errorf("url is required"), nil
			}
			res := probe.GrpcWebProbe(ctx, t.probeHTTPClient(ctx, "grpc_web_probe"), a.URL, a.Headers)
			if res.Error != "" && res.Status == 0 {
				return actool.Errorf(res.Error), nil
			}
			return jsonResult(res)
		})
}

func (t *ToolSet) aiRedTeamTool() actool.CoreTool {
	return writeTool("ai_redteam",
		"AI/LLM attack suite. chat_scan probes prompt injection, system-prompt leakage, RAG context exfiltration, model fingerprinting, tool invocation and scope escape against a chat/agent endpoint; mcp_scan initializes an HTTP MCP server and detects tool-description poisoning and high-impact tools.",
		obj(map[string]any{
			"action":        map[string]any{"type": "string", "enum": []string{"chat_scan", "mcp_scan"}, "description": "operation"},
			"url":           str("chat endpoint or MCP HTTP endpoint URL"),
			"headers":       map[string]any{"type": "object", "description": "request headers"},
			"method":        str("HTTP method for chat_scan (default POST)"),
			"model":         str("model name for default OpenAI-compatible body"),
			"body_template": str("optional request body template with {{PAYLOAD}} or {{PAYLOAD_JSON}}"),
			"categories":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional categories to run"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action       string            `json:"action"`
				URL          string            `json:"url"`
				Headers      map[string]string `json:"headers"`
				Method       string            `json:"method"`
				Model        string            `json:"model"`
				BodyTemplate string            `json:"body_template"`
				Categories   []string          `json:"categories"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url is required"), nil
			}
			client := t.probeHTTPClient(ctx, "ai_redteam")
			switch strings.ToLower(a.Action) {
			case "mcp_scan":
				res := probe.MCPProbe(ctx, client, a.URL, a.Headers)
				if res.Error != "" && len(res.Tools) == 0 {
					return actool.Errorf(res.Error), nil
				}
				return jsonResult(res)
			default:
				res := probe.RedTeamChat(ctx, client, probe.RedTeamTarget{URL: a.URL, Headers: a.Headers, Method: a.Method, Model: a.Model, BodyTemplate: a.BodyTemplate, Categories: a.Categories})
				if res.Error != "" {
					return actool.Errorf(res.Error), nil
				}
				return jsonResult(res)
			}
		})
}

func (t *ToolSet) cloudPivotTool() actool.CoreTool {
	return writeTool("cloud_pivot",
		"Cloud + identity pivot lab. metadata probes AWS IMDSv2/GCP/Azure metadata relative to a URL; s3/iam enumerate with SigV4 credentials; k8s enumerates namespaces/pods/secrets with a bearer token. Uses the scope-gated HTTP client.",
		obj(map[string]any{
			"action":        map[string]any{"type": "string", "enum": []string{"metadata", "s3", "iam", "k8s"}, "description": "operation"},
			"url":           str("base URL for metadata or endpoint/API server"),
			"provider":      str("aws|gcp|azure for metadata"),
			"access_key":    str("AWS access key id"),
			"secret_key":    str("AWS secret access key"),
			"session_token": str("AWS session token"),
			"region":        str("AWS region (default us-east-1)"),
			"token":         str("Kubernetes bearer token"),
			"headers":       map[string]any{"type": "object", "description": "request headers"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action       string            `json:"action"`
				URL          string            `json:"url"`
				Provider     string            `json:"provider"`
				AccessKey    string            `json:"access_key"`
				SecretKey    string            `json:"secret_key"`
				SessionToken string            `json:"session_token"`
				Region       string            `json:"region"`
				Token        string            `json:"token"`
				Headers      map[string]string `json:"headers"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			client := t.probeHTTPClient(ctx, "cloud_pivot")
			creds := &cloudpivot.Credentials{Provider: "aws", AccessKeyID: a.AccessKey, SecretAccessKey: a.SecretKey, SessionToken: a.SessionToken}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "s3":
				if a.URL == "" || a.AccessKey == "" {
					return actool.Errorf("url, access_key and secret_key required"), nil
				}
				res := cloudpivot.ListS3Buckets(ctx, client, a.URL, creds, a.Region)
				if res.Error != "" {
					return actool.Errorf(res.Error), nil
				}
				return jsonResult(res)
			case "iam":
				if a.URL == "" || a.AccessKey == "" {
					return actool.Errorf("url, access_key and secret_key required"), nil
				}
				res := cloudpivot.ListIAMUsers(ctx, client, a.URL, creds, a.Region)
				if res.Error != "" {
					return actool.Errorf(res.Error), nil
				}
				return jsonResult(res)
			case "k8s":
				if a.URL == "" {
					return actool.Errorf("url is required"), nil
				}
				res := cloudpivot.ProbeKubernetes(ctx, client, a.URL, a.Token, a.Headers)
				if res.Error != "" {
					return actool.Errorf(res.Error), nil
				}
				return jsonResult(res)
			default:
				res := cloudpivot.ProbeMetadata(ctx, client, a.URL, a.Provider)
				if res.Error != "" && res.Credentials == nil {
					return actool.Errorf(res.Error), nil
				}
				return jsonResult(res)
			}
		})
}

func (t *ToolSet) identityAuditTool() actool.CoreTool {
	return writeTool("identity_audit",
		"Identity-provider attack probes: jwt inspects a JWT (alg none, jku/x5u/kid, exp); jwt_accept tests whether an endpoint accepts an unsigned alg=none token; oauth tests redirect_uri variants; oidc audits OIDC discovery; saml audits SAML IdP metadata.",
		obj(map[string]any{
			"action":        map[string]any{"type": "string", "enum": []string{"jwt", "jwt_accept", "oauth", "oidc", "saml"}, "description": "operation"},
			"token":         str("JWT for jwt/jwt_accept"),
			"url":           str("endpoint URL / authorize URL / issuer URL"),
			"headers":       map[string]any{"type": "object", "description": "request headers"},
			"client_id":     str("OAuth client id"),
			"redirect_uris": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "redirect URIs to test"},
			"scope":         str("OAuth scope"),
			"issuer":        str("OIDC issuer URL (defaults to url)"),
			"xml":           str("SAML metadata XML"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action       string            `json:"action"`
				Token        string            `json:"token"`
				URL          string            `json:"url"`
				Headers      map[string]string `json:"headers"`
				ClientID     string            `json:"client_id"`
				RedirectURIs []string          `json:"redirect_uris"`
				Scope        string            `json:"scope"`
				Issuer       string            `json:"issuer"`
				XML          string            `json:"xml"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			client := t.probeHTTPClient(ctx, "identity_audit")
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "jwt":
				if a.Token == "" {
					return actool.Errorf("token is required"), nil
				}
				return jsonResult(identity.InspectJWT(a.Token))
			case "jwt_accept":
				if a.Token == "" || a.URL == "" {
					return actool.Errorf("token and url are required"), nil
				}
				res := identity.ProbeJWTAcceptance(ctx, client, a.URL, a.Token, a.Headers)
				if res.Error != "" {
					return actool.Errorf(res.Error), nil
				}
				return jsonResult(res)
			case "oauth":
				if a.URL == "" || a.ClientID == "" || len(a.RedirectURIs) == 0 {
					return actool.Errorf("url, client_id and redirect_uris are required"), nil
				}
				return jsonResult(identity.ProbeOAuthRedirect(ctx, client, a.URL, a.ClientID, a.RedirectURIs, a.Scope))
			case "oidc":
				iss := a.Issuer
				if iss == "" {
					iss = a.URL
				}
				if iss == "" {
					return actool.Errorf("url or issuer is required"), nil
				}
				res := identity.ProbeOIDC(ctx, client, iss)
				if res.Error != "" && res.Status == 0 {
					return actool.Errorf(res.Error), nil
				}
				return jsonResult(res)
			case "saml":
				if a.XML == "" {
					return actool.Errorf("xml is required"), nil
				}
				return jsonResult(identity.AuditSAMLMetadata([]byte(a.XML)))
			default:
				return actool.Errorf("unknown action"), nil
			}
		})
}

func (t *ToolSet) web3InvariantTool() actool.CoreTool {
	return writeTool("web3_invariant",
		"Web3 invariant engine: fork_test generates a Foundry fork test harness; permit_test generates an ERC-2612 replay test; storage_diff compares EIP-1967 and custom storage slots across two blocks via JSON-RPC; abi_audit flags initializer/upgrade/permit/privileged function surfaces.",
		obj(map[string]any{
			"action":          map[string]any{"type": "string", "enum": []string{"fork_test", "permit_test", "storage_diff", "abi_audit"}, "description": "operation"},
			"contract":        str("contract name for fork_test"),
			"address":         str("contract address"),
			"rpc_url":         str("JSON-RPC URL for storage_diff"),
			"block_a":         str("first block number/tag"),
			"block_b":         str("second block number/tag"),
			"slots":           map[string]any{"type": "object", "description": "extra slot name -> slot hex"},
			"function":        str("function signature for fork_test"),
			"args":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Solidity argument expressions"},
			"test_name":       str("test function name"),
			"expect_revert":   map[string]any{"type": "boolean", "description": "expect the call to revert"},
			"expected_return": str("expected uint256 return expression"),
			"invariant_note":  str("invariant note"),
			"abi":             str("contract ABI JSON for abi_audit"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action         string            `json:"action"`
				Contract       string            `json:"contract"`
				TokenName      string            `json:"token_name"`
				Address        string            `json:"address"`
				RPCURL         string            `json:"rpc_url"`
				BlockA         string            `json:"block_a"`
				BlockB         string            `json:"block_b"`
				Slots          map[string]string `json:"slots"`
				Function       string            `json:"function"`
				Args           []string          `json:"args"`
				TestName       string            `json:"test_name"`
				ExpectRevert   bool              `json:"expect_revert"`
				ExpectedReturn string            `json:"expected_return"`
				InvariantNote  string            `json:"invariant_note"`
				ABI            string            `json:"abi"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "storage_diff":
				if a.RPCURL == "" || a.Address == "" {
					return actool.Errorf("rpc_url and address are required"), nil
				}
				res := web3inv.StorageDiff(ctx, t.probeHTTPClient(ctx, "web3_invariant"), a.RPCURL, a.Address, a.BlockA, a.BlockB, a.Slots)
				if res.Error != "" {
					return actool.Errorf(res.Error), nil
				}
				return jsonResult(res)
			case "abi_audit":
				if a.ABI == "" {
					return actool.Errorf("abi is required"), nil
				}
				res := web3inv.AuditABI(a.ABI)
				if res.Error != "" {
					return actool.Errorf(res.Error), nil
				}
				return jsonResult(res)
			case "permit_test":
				return jsonResult(map[string]any{"solidity": web3inv.GeneratePermitReplayTest(a.TokenName, a.Address, a.Contract, a.Function)})
			default:
				return jsonResult(map[string]any{"solidity": web3inv.GenerateFoundryTest(web3inv.ForkTestSpec{
					TestName: a.TestName, Contract: a.Contract, Address: a.Address, Function: a.Function,
					Args: a.Args, ExpectRevert: a.ExpectRevert, ExpectedReturn: a.ExpectedReturn, InvariantNote: a.InvariantNote,
				})})
			}
		})
}

func (t *ToolSet) adaptiveFetchTool() actool.CoreTool {
	return writeTool("adaptive_fetch",
		"Adaptive WAF evasion loop: fetch a URL by rotating curl_cffi browser fingerprints and pacing on 403/429/challenge responses, caching the winning profile per host; stats returns per-host/profile success telemetry.",
		obj(map[string]any{
			"action":        map[string]any{"type": "string", "enum": []string{"fetch", "stats"}, "description": "operation"},
			"url":           str("http(s) URL"),
			"method":        str("HTTP method (default GET)"),
			"headers":       map[string]any{"type": "object", "description": "request headers"},
			"body":          str("request body"),
			"profiles":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "profile rotation order"},
			"max_attempts":  map[string]any{"type": "number", "description": "maximum attempts"},
			"base_delay_ms": map[string]any{"type": "number", "description": "base backoff delay in ms"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action      string            `json:"action"`
				URL         string            `json:"url"`
				Method      string            `json:"method"`
				Headers     map[string]string `json:"headers"`
				Body        string            `json:"body"`
				Profiles    []string          `json:"profiles"`
				MaxAttempts int               `json:"max_attempts"`
				BaseDelayMS int               `json:"base_delay_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.ToLower(a.Action) == "stats" {
				return jsonResult(map[string]any{"stats": evaloop.Default.Stats()})
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url is required"), nil
			}
			a.Headers = applySessionAuthMap(hostFromURL(a.URL), a.Headers)
			gp, err := t.ephemeralGate(ctx, "adaptive_fetch")
			if err != nil {
				return actool.Errorf("egress gate: " + err.Error()), nil
			}
			defer gp.Close()
			req := evaloop.Request{URL: a.URL, Method: a.Method, Headers: a.Headers, Body: a.Body, Profiles: a.Profiles, MaxAttempts: a.MaxAttempts, BaseDelayMS: a.BaseDelayMS}
			fetcher := func(c context.Context, profile string, r evaloop.Request) (evaloop.Response, error) {
				pres, err := probe.Impersonate(c, probe.ImpersonateRequest{
					URL: r.URL, Method: r.Method, Headers: r.Headers, Body: []byte(r.Body),
					Impersonate: profile, Timeout: 30 * time.Second, ProxyURL: gp.URL(), MaxBodyBytes: 1 << 20,
				})
				if err != nil {
					return evaloop.Response{}, err
				}
				return evaloop.Response{Status: pres.Status, Headers: pres.Headers, Body: string(pres.Body), Profile: profile}, nil
			}
			if t.as != nil && t.taskID > 0 {
				if pol, err := t.as.DB().GetHostRatePolicy(t.taskID, hostFromURL(a.URL)); err == nil && pol.CooldownUntil != nil {
					if d := time.Until(*pol.CooldownUntil); d > 0 {
						select {
						case <-time.After(d):
						case <-ctx.Done():
							return actool.Errorf("adaptive_fetch canceled: " + ctx.Err().Error()), nil
						}
					}
				}
			}
			res := evaloop.Default.Run(ctx, fetcher, req)
			if t.as != nil && t.taskID > 0 && (res.Status == 429 || res.Status == 403) {
				_, _ = t.as.DB().NoteHostSignal(t.taskID, hostFromURL(a.URL), res.Status, 0, res.Status == 403)
			}
			res.Body = probe.StripBoilerplate("", res.Body)
			out := map[string]any{"result": res}
			if t.as != nil && t.taskID > 0 {
				if pol, err := t.as.DB().GetHostRatePolicy(t.taskID, hostFromURL(a.URL)); err == nil && pol.BrowserRequired {
					out["browser_required"] = true
					out["hint"] = "repeated challenges: use challenge_solve before retrying"
				}
			}
			if best := evaloop.Default.BestFor(hostFromURL(a.URL)); best != "" {
				out["winner"] = best
			}
			if res.Status == 0 {
				out["stats"] = evaloop.Default.Stats()
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) swarmControlTool() actool.CoreTool {
	return writeTool("swarm_control",
		"Distributed worker swarm and continuous monitoring coordinator: register/heartbeat/list nodes, assign/complete task leases with capacity, add/list/due/mark schedules, compute endpoint drift, and verify/extract new-asset webhooks.",
		obj(map[string]any{
			"action":           map[string]any{"type": "string", "enum": []string{"nodes", "register", "heartbeat", "assign", "complete", "schedules", "add_schedule", "due", "mark_run", "drift", "webhook"}, "description": "operation"},
			"node_id":          str("node identifier"),
			"url":              str("node URL or schedule target"),
			"capacity":         map[string]any{"type": "number", "description": "node capacity"},
			"task_id":          str("task id for assignment"),
			"priority":         map[string]any{"type": "number", "description": "assignment priority"},
			"reason":           str("assignment reason"),
			"assignment_id":    str("assignment id for complete"),
			"name":             str("schedule name"),
			"targets":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "schedule targets"},
			"interval_seconds": map[string]any{"type": "number", "description": "schedule interval"},
			"enabled":          map[string]any{"type": "boolean", "description": "schedule enabled"},
			"schedule_id":      str("schedule id"),
			"previous":         map[string]any{"type": "array", "description": "previous endpoint fingerprints for drift"},
			"current":          map[string]any{"type": "array", "description": "current endpoint fingerprints for drift"},
			"body":             str("webhook raw JSON body"),
			"secret":           str("webhook HMAC secret"),
			"signature":        str("webhook signature header"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action          string                      `json:"action"`
				NodeID          string                      `json:"node_id"`
				URL             string                      `json:"url"`
				Capacity        int                         `json:"capacity"`
				TaskID          string                      `json:"task_id"`
				Priority        int                         `json:"priority"`
				Reason          string                      `json:"reason"`
				AssignmentID    string                      `json:"assignment_id"`
				Name            string                      `json:"name"`
				Targets         []string                    `json:"targets"`
				IntervalSeconds int                         `json:"interval_seconds"`
				Enabled         bool                        `json:"enabled"`
				ScheduleID      string                      `json:"schedule_id"`
				Previous        []swarm.EndpointFingerprint `json:"previous"`
				Current         []swarm.EndpointFingerprint `json:"current"`
				Body            string                      `json:"body"`
				Secret          string                      `json:"secret"`
				Signature       string                      `json:"signature"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			c := swarm.Default
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "register":
				if err := c.RegisterNode(swarm.Node{ID: a.NodeID, URL: a.URL, Capacity: a.Capacity}); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"registered": a.NodeID})
			case "heartbeat":
				if err := c.Heartbeat(a.NodeID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"ok": true})
			case "assign":
				assignment, err := c.Assign(a.TaskID, a.NodeID, a.Priority, a.Reason)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(assignment)
			case "complete":
				if err := c.CompleteAssignment(a.AssignmentID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"completed": a.AssignmentID})
			case "schedules":
				return jsonResult(c.Schedules())
			case "add_schedule":
				s, err := c.AddSchedule(swarm.Schedule{ID: a.ScheduleID, Name: a.Name, Targets: a.Targets, IntervalSeconds: a.IntervalSeconds, Enabled: a.Enabled})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(s)
			case "due":
				return jsonResult(c.Due(time.Now()))
			case "mark_run":
				if err := c.MarkRun(a.ScheduleID, time.Now()); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"marked": a.ScheduleID})
			case "drift":
				return jsonResult(swarm.Diff(a.Previous, a.Current))
			case "webhook":
				if a.Body == "" {
					return actool.Errorf("body is required"), nil
				}
				return jsonResult(swarm.ParseTrigger([]byte(a.Body), a.Secret, a.Signature))
			default:
				return jsonResult(map[string]any{"nodes": c.Nodes(time.Now()), "assignments": c.Assignments()})
			}
		})
}

func (t *ToolSet) mobileDeepTool() actool.CoreTool {
	return writeTool("mobile_deep_audit",
		"Mobile/desktop attack helpers: frida emits TLS-pinning bypass scripts for Android/iOS; android parses a manifest for exported components and generates adb intent commands; ios audits Info.plist URL schemes/ATS and simctl commands; electron audits package/main/preload for Node integration, contextIsolation, webSecurity and IPC exposure.",
		obj(map[string]any{
			"action":       map[string]any{"type": "string", "enum": []string{"frida", "android", "ios", "electron"}, "description": "operation"},
			"platforms":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "android/ios for frida"},
			"xml":          str("AndroidManifest.xml or iOS Info.plist XML"),
			"package":      str("Android package id"),
			"package_json": str("Electron package.json content"),
			"sources":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "main/preload JS source strings for electron"},
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action      string   `json:"action"`
				Platforms   []string `json:"platforms"`
				XML         string   `json:"xml"`
				Package     string   `json:"package"`
				PackageJSON string   `json:"package_json"`
				Sources     []string `json:"sources"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "frida":
				return jsonResult(deep.SSLPinningBypassScripts(a.Platforms...))
			case "android":
				if a.XML == "" {
					return actool.Errorf("xml is required"), nil
				}
				return jsonResult(deep.AuditAndroidManifest([]byte(a.XML), a.Package))
			case "ios":
				if a.XML == "" {
					return actool.Errorf("xml is required"), nil
				}
				return jsonResult(deep.AuditIOSPlist([]byte(a.XML)))
			case "electron":
				return jsonResult(deep.AuditElectron([]byte(a.PackageJSON), a.Sources...))
			default:
				return actool.Errorf("unknown action"), nil
			}
		})
}

func (t *ToolSet) reportAssistantTool() actool.CoreTool {
	return writeTool("report_assistant",
		"Report-assistant intelligence: cvss computes CVSS 3.1 base score from a vector; score combines CVSS/EPSS/KEV into priority; duplicates ranks similar findings; template renders HackerOne/Bugcrowd/Immunefi/generic reports; redact masks secrets, emails, tokens and hashes.",
		obj(map[string]any{
			"action":     map[string]any{"type": "string", "enum": []string{"cvss", "score", "duplicates", "template", "redact"}, "description": "operation"},
			"vector":     str("CVSS 3.1 vector"),
			"epss":       map[string]any{"type": "number", "description": "EPSS probability 0..1"},
			"kev":        map[string]any{"type": "boolean", "description": "CISA KEV listed"},
			"finding":    map[string]any{"type": "object", "description": "finding text for duplicates"},
			"candidates": map[string]any{"type": "array", "description": "candidate findings for duplicates"},
			"threshold":  map[string]any{"type": "number", "description": "duplicate similarity threshold"},
			"platform":   str("hackerone|bugcrowd|immunefi|generic"),
			"report":     map[string]any{"type": "object", "description": "AssistantFinding fields for template"},
			"text":       str("text to redact"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action     string                  `json:"action"`
				Vector     string                  `json:"vector"`
				EPSS       float64                 `json:"epss"`
				KEV        bool                    `json:"kev"`
				Finding    report.FindingText      `json:"finding"`
				Candidates []report.FindingText    `json:"candidates"`
				Threshold  float64                 `json:"threshold"`
				Platform   string                  `json:"platform"`
				Report     report.AssistantFinding `json:"report"`
				Text       string                  `json:"text"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "cvss":
				score, sev, err := report.CVSS31Score(a.Vector)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"score": score, "severity": sev})
			case "score":
				res, err := report.ScoreImpact(a.Vector, a.EPSS, a.KEV)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(res)
			case "duplicates":
				return jsonResult(map[string]any{"matches": report.FindDuplicates(a.Finding, a.Candidates, a.Threshold)})
			case "template":
				out, err := report.RenderPlatformReport(a.Platform, a.Report)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text(out), nil
			default:
				return jsonResult(map[string]any{"redacted": report.RedactSecrets(a.Text)})
			}
		})
}

func (t *ToolSet) surfaceSchemaTool() actool.CoreTool {
	return writeTool("surface_schema",
		"Attack-surface parser from traffic: infer builds an OpenAPI 3.0-style schema from captured HTTP records; diff compares it with a published spec to find undocumented endpoints, shadowed/undocumented parameters and status drift; tests generates probe requests for the gaps.",
		obj(map[string]any{
			"action":    map[string]any{"type": "string", "enum": []string{"infer", "diff", "tests"}, "description": "operation"},
			"records":   map[string]any{"type": "array", "description": "captured records [{method,url,request_headers,request_body,response_status,response_headers,response_body}]"},
			"published": map[string]any{"type": "object", "description": "published OpenAPI document"},
			"inferred":  map[string]any{"type": "object", "description": "previously inferred schema for tests"},
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action    string                 `json:"action"`
				Records   []traffic.SchemaRecord `json:"records"`
				Published map[string]any         `json:"published"`
				Inferred  map[string]any         `json:"inferred"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "diff":
				if a.Published == nil {
					return actool.Errorf("published spec is required"), nil
				}
				inf := a.Inferred
				if inf == nil {
					inf = traffic.InferOpenAPI(a.Records)
				}
				return jsonResult(traffic.DiffSchemas(inf, a.Published))
			case "tests":
				if a.Published == nil {
					return actool.Errorf("published spec is required"), nil
				}
				inf := a.Inferred
				if inf == nil {
					inf = traffic.InferOpenAPI(a.Records)
				}
				return jsonResult(map[string]any{"tests": traffic.GenerateTests(traffic.DiffSchemas(inf, a.Published))})
			default:
				return jsonResult(traffic.InferOpenAPI(a.Records))
			}
		})
}

func hostFromURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if u, err := urlParse(raw); err == nil {
		return u
	}
	return raw
}

func urlParse(raw string) (string, error) {
	// Local minimal host extractor to avoid importing net/url twice under aliases.
	s := raw
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "", io.EOF
	}
	return s, nil
}

// evidence tool helpers (also usable by server-side bundle endpoint via package).
var _ = bytes.NewReader
var _ = base64.StdEncoding
var _ = os.ReadFile
var _ = evidence.Build
