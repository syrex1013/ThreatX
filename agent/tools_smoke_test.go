package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestEveryToolCatalogWiring verifies no duplicate names across agent tool
// sets, every tool has a description and a valid JSON-schema object, required
// entries are non-blank, and every new offensive tool is exposed to all three
// execution agents.
func TestEveryToolCatalogWiring(t *testing.T) {
	ts := NewToolSet(nil, "")
	sets := map[string][]actool.CoreTool{
		"mainagent": ts.MainAgentTools(),
		"planner":   ts.PlannerTools(),
		"worker":    ts.WorkerTools(),
		"mode":      ts.ModeTools(),
		"extra":     ts.OffensiveExtraTools(),
	}
	bySet := map[string]map[string]bool{}
	for name, tools := range sets {
		seen := map[string]bool{}
		bySet[name] = seen
		for _, tool := range tools {
			if tool == nil {
				t.Fatalf("%s: nil tool", name)
			}
			key := tool.Name()
			if key == "" || strings.ContainsAny(key, " \t\n") {
				t.Fatalf("%s: invalid tool name %q", name, key)
			}
			if seen[key] {
				t.Fatalf("%s: duplicate tool %q", name, key)
			}
			seen[key] = true
			if strings.TrimSpace(tool.Description()) == "" {
				t.Errorf("%s/%s: empty description", name, key)
			}
			raw, err := json.Marshal(tool.InputSchema())
			if err != nil {
				t.Errorf("%s/%s: schema not serializable: %v", name, key, err)
				continue
			}
			var schema struct {
				Type       string         `json:"type"`
				Properties map[string]any `json:"properties"`
				Required   []string       `json:"required"`
			}
			if err := json.Unmarshal(raw, &schema); err != nil {
				t.Errorf("%s/%s: schema not an object: %v", name, key, err)
				continue
			}
			if schema.Type != "object" {
				t.Errorf("%s/%s: schema type=%q, want object", name, key, schema.Type)
			}
			for _, r := range schema.Required {
				if strings.TrimSpace(r) == "" {
					t.Errorf("%s/%s: blank required entry in %s", name, key, raw)
				}
				if _, ok := schema.Properties[r]; !ok {
					t.Errorf("%s/%s: required %q not in properties: %s", name, key, r, raw)
				}
			}
		}
	}
	seeds := BuiltinToolSeeds()
	seedByKey := map[string]ToolSeed{}
	for _, s := range seeds {
		if _, dup := seedByKey[s.Key]; dup {
			t.Fatalf("duplicate seed key %q", s.Key)
		}
		seedByKey[s.Key] = s
	}
	newTools := []string{
		"race_http", "desync_probe", "waf_differential", "waf_bypass", "waf_probe",
		"http_login_check", "ssrf_probe", "dir_probe", "expand_cidr", "tcp_probe",
		"oob_probe", "fingerprint_response", "attack_state", "failed_angles",
		"coverage_domains", "credential_matrix", "dead_host", "route_catalog", "auth_matrix", "c2_lab", "postex_toolchain",
		"fofa_query", "apk_analyze", "wechat_pipeline", "vulndb_lookup",
		"protocol_probe", "surface_toolchain", "sast_audit", "retest_record", "egress_plan", "browser_capture", "http_impersonate", "challenge_solve", "chain_plan", "nuclei_scan", "diff_finding", "graphql_scan", "ws_probe", "http2_probe", "grpc_web_probe", "ai_redteam", "cloud_pivot", "identity_audit", "web3_invariant", "adaptive_fetch", "swarm_control", "mobile_deep_audit", "report_assistant", "surface_schema", "coverage_advisor", "exploitdb_search", "exploitdb_inspect", "exploitdb_download", "exploitdb_sync", "exploitdb_use", "exploitdb_modify", "exploitdb_poc_prepare",
	}
	for _, key := range newTools {
		for _, agentKey := range []string{"worker", "planner", "mainagent"} {
			if !bySet[agentKey][key] {
				t.Errorf("%s tool set missing %q", agentKey, key)
			}
		}
		seed, ok := seedByKey[key]
		if !ok {
			t.Errorf("BuiltinToolSeeds missing %q", key)
			continue
		}
		if len(seed.Agents) == 0 {
			t.Errorf("seed %q is default-unbound", key)
		}
	}
	for _, modeKey := range []string{"jepa_hint", "set_task_mode"} {
		if !bySet["mode"][modeKey] {
			t.Errorf("mode tool set missing %q", modeKey)
		}
	}
}

// TestSafeToolHandlers exercises offline-safe handlers end to end without a
// store or network so schema/argument/format regressions fail loudly.
func TestSafeToolHandlers(t *testing.T) {
	ts := NewToolSet(nil, "")
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "app.js"), []byte(`const api = "https://api.example.com/v1/x";`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte(`q := "SELECT * FROM u WHERE id=" + id`), 0o644)

	calls := []struct {
		tool string
		in   string
	}{
		{"fingerprint_response", `{"body":"Just a moment... cf-chl-bypass"}`},
		{"vulndb_lookup", `{"action":"version"}`},
		{"vulndb_lookup", `{"action":"match","query":"CVE-2021-44228"}`},
		{"protocol_probe", `{"action":"list"}`},
		{"surface_toolchain", `{"action":"list"}`},
		{"apk_analyze", `{"action":"parse_badging","output":"package: name='com.x' versionCode='1' versionName='1.0'"}`},
		{"wechat_pipeline", `{"action":"analyze","path":"` + dir + `"}`},
		{"waf_bypass", `{"kind":"sqli"}`},
		{"c2_lab", `{"action":"payload","implant":"i1","platform":"bash","callback":"http://127.0.0.1:9000"}`},
		{"sast_audit", `{"action":"trace","content":"x := r.URL.Query().Get(\"id\")\ndb.Query(x)","source":"r\\.URL","sink":"db\\.Query"}`},
		{"sast_audit", `{"action":"scan_local","path":"` + dir + `"}`},
		{"browser_capture", `{"action":"status"}`},
		{"public_rpc", `{"action":"list"}`},
		{"chain_plan", `{"action":"plan","findings":[]}`},
		{"nuclei_scan", `{"action":"list"}`},
		{"diff_finding", `{"before":{"status":200,"body":"a"},"after":{"status":200,"body":"b"}}`},
		{"identity_audit", `{"action":"jwt","token":"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."}`},
		{"web3_invariant", `{"action":"abi_audit","abi":"[{\"type\":\"function\",\"name\":\"initialize\"}]"}`},
		{"adaptive_fetch", `{"action":"stats"}`},
		{"swarm_control", `{"action":"nodes"}`},
		{"mobile_deep_audit", `{"action":"frida"}`},
		{"report_assistant", `{"action":"cvss","vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}`},
		{"surface_schema", `{"action":"infer","records":[]}`},
		{"egress_plan", `{"clash":"proxies:\n  - name: p1\n    type: http\n    server: 127.0.0.1\n    port: 8080\n    username: u\n    password: s3cret"}`},
		{"retest_record", `{"finding_id":1,"retest_id":2,"commands":[{"argv":["echo","proof-token"]}]}`},
		{"exploitdb_search", `{"query":"apache"}`},
		{"exploitdb_inspect", `{"id":"1"}`},
	}
	// Index tools across all sets.
	tools := map[string]actool.CoreTool{}
	for _, list := range [][]actool.CoreTool{ts.WorkerTools(), ts.PlannerTools(), ts.MainAgentTools(), ts.ModeTools()} {
		for _, tl := range list {
			tools[tl.Name()] = tl
		}
	}
	for _, c := range calls {
		tl, ok := tools[c.tool]
		if !ok {
			t.Errorf("tool %q not found", c.tool)
			continue
		}
		res, err := tl.Call(context.Background(), json.RawMessage(c.in), nil)
		if err != nil {
			t.Errorf("%s call error: %v", c.tool, err)
			continue
		}
		if res.IsError {
			t.Errorf("%s returned error result: %s", c.tool, res.Flatten())
			continue
		}
		text := res.Flatten()
		if strings.TrimSpace(text) == "" {
			t.Errorf("%s returned empty output", c.tool)
			continue
		}
		if strings.Contains(text, "s3cret") {
			t.Errorf("%s leaked proxy password in output: %s", c.tool, text)
		}
	}
}
