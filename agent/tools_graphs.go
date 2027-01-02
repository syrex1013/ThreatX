package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/adgraph"
	"github.com/syrex1013/ThreatX/cloudgraph"
	"github.com/syrex1013/ThreatX/codegraph"
)

func (t *ToolSet) codegraphQueryTool() actool.CoreTool {
	return readTool("codegraph_query",
		"Read-only offline workspace code index (JS/TS, Go, Python, PHP, Java, Ruby, C/C++). Actions: symbols, callers, callees, routes, sinks. Non-core: retrieved by Tool-RAG when the intent involves source review.",
		obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"symbols", "callers", "callees", "routes", "sinks"}, "description": "query action"},
			"query":  str("symbol name, route path, file path, or substring filter"),
			"root":   str("workspace root directory (defaults to the run workspace base)"),
			"limit":  intp("max results (default 100)"),
		}, "action"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action string `json:"action"`
				Query  string `json:"query"`
				Root   string `json:"root"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			root := strings.TrimSpace(a.Root)
			if root == "" {
				root = strings.TrimSpace(t.workBase)
			}
			if root == "" {
				return actool.Errorf("root is required (no workspace base configured)"), nil
			}
			out, err := codegraph.QueryWorkspace(root, a.Action, a.Query, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"action": a.Action, "results": out})
		})
}

func (t *ToolSet) adgraphPathsTool() actool.CoreTool {
	return readTool("adgraph_paths",
		"Read-only offline AD/LDAP/BloodHound JSON shortest-path permission query. Pass the local export file path and from/to principals (e.g. user or group). Non-core: retrieved by Tool-RAG when AD paths are relevant.",
		obj(map[string]any{
			"path":      str("local BloodHound/generic JSON export path"),
			"from":      str("source principal/name/objectid"),
			"to":        str("target principal/group/computer/objectid"),
			"max_depth": intp("maximum path length (default 8, max 16)"),
		}, "path", "from", "to"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path     string `json:"path"`
				From     string `json:"from"`
				To       string `json:"to"`
				MaxDepth int    `json:"max_depth"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Path) == "" || strings.TrimSpace(a.From) == "" || strings.TrimSpace(a.To) == "" {
				return actool.Errorf("path, from, and to are required"), nil
			}
			paths, err := adgraph.ShortestPathsFile(a.Path, a.From, a.To, a.MaxDepth)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"from": a.From, "to": a.To, "paths": paths, "count": len(paths)})
		})
}

func (t *ToolSet) cloudgraphPathsTool() actool.CoreTool {
	return readTool("cloudgraph_paths",
		"Read-only offline cloud/Kubernetes RBAC export shortest-path permission query (AWS IAM, Azure role assignments, GCP bindings, K8s RoleBindings). Pass the local JSON export path, from principal, optional to resource/role and action permission filter. Non-core: retrieved by Tool-RAG when cloud permissions are relevant.",
		obj(map[string]any{
			"path":       str("local IAM/RBAC JSON export path"),
			"from":       str("source principal (user/role/service account)"),
			"to":         str("optional target resource/role/action node"),
			"permission": str("optional action glob/substring filter (e.g. s3:* or GetObject)"),
			"max_depth":  intp("maximum path length (default 8, max 16)"),
		}, "path", "from"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path       string `json:"path"`
				From       string `json:"from"`
				To         string `json:"to"`
				Permission string `json:"permission"`
				MaxDepth   int    `json:"max_depth"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Path) == "" || strings.TrimSpace(a.From) == "" {
				return actool.Errorf("path and from are required"), nil
			}
			g, err := cloudgraph.LoadFile(a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var paths []cloudgraph.Path
			if strings.TrimSpace(a.Permission) != "" {
				paths = g.PermissionPaths(a.From, a.To, a.Permission, a.MaxDepth)
			} else if strings.TrimSpace(a.To) != "" {
				for _, nodes := range g.ShortestPaths(a.From, a.To, a.MaxDepth) {
					paths = append(paths, cloudgraph.Path{Nodes: nodes})
				}
			} else {
				paths = g.PermissionPaths(a.From, "", a.Permission, a.MaxDepth)
			}
			return jsonResult(map[string]any{"from": a.From, "to": a.To, "permission": a.Permission, "paths": paths, "count": len(paths)})
		})
}
