// Package cloudgraph reads offline AWS/Azure/GCP/Kubernetes RBAC exports and
// answers shortest-path permission queries. Read-only; no cloud API calls.
package cloudgraph

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type Edge struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Action string `json:"action,omitempty"`
	Kind   string `json:"kind,omitempty"`
}

type Path struct {
	Nodes   []string `json:"nodes"`
	Actions []string `json:"actions,omitempty"`
}

type Graph struct {
	Nodes []string `json:"nodes"`
	Edges []Edge   `json:"edges"`
	adj   map[string][]Edge
	lower map[string]string
}

func newGraph() *Graph {
	return &Graph{adj: map[string][]Edge{}, lower: map[string]string{}}
}

func key(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func (g *Graph) addNode(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	k := key(name)
	if existing, ok := g.lower[k]; ok {
		return existing
	}
	g.lower[k] = name
	g.Nodes = append(g.Nodes, name)
	return name
}

func (g *Graph) addEdge(from, to, action, kind string) {
	from, to = g.addNode(from), g.addNode(to)
	if from == "" || to == "" || key(from) == key(to) {
		return
	}
	e := Edge{From: from, To: to, Action: strings.TrimSpace(action), Kind: strings.TrimSpace(kind)}
	if e.Action == "" {
		e.Action = e.Kind
	}
	if e.Action == "" {
		e.Action = "allow"
	}
	g.Edges = append(g.Edges, e)
	g.adj[key(from)] = append(g.adj[key(from)], e)
}

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

func anyList(v any) []any {
	if arr, ok := v.([]any); ok {
		return arr
	}
	return nil
}

func strList(v any) []string {
	arr := anyList(v)
	if arr == nil {
		if s, ok := v.(string); ok && s != "" {
			return []string{s}
		}
		return nil
	}
	var out []string
	for _, x := range arr {
		if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, s)
		} else if m, ok := x.(map[string]any); ok {
			if s := str(m, "name", "id", "value", "action", "resource"); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func globToMatch(pattern, target string) bool {
	pattern, target = strings.ToLower(strings.TrimSpace(pattern)), strings.ToLower(strings.TrimSpace(target))
	if pattern == "" || pattern == "*" || pattern == target {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(target, strings.TrimSuffix(pattern, "*"))
	}
	return strings.Contains(target, pattern)
}

// ParseJSON parses a generic graph, IAM policy, cloud IAM bindings or K8s RBAC
// export into a permission graph.
func ParseJSON(data []byte) (*Graph, error) {
	trim := strings.TrimSpace(string(data))
	if trim == "" {
		return nil, fmt.Errorf("cloudgraph: empty input")
	}
	var doc any
	if err := json.Unmarshal([]byte(trim), &doc); err != nil {
		return nil, fmt.Errorf("cloudgraph: invalid json: %w", err)
	}
	g := newGraph()
	switch x := doc.(type) {
	case []any:
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				parseObject(g, m)
			}
		}
	case map[string]any:
		parseObject(g, x)
	default:
		return nil, fmt.Errorf("cloudgraph: unsupported JSON shape")
	}
	if len(g.Nodes) == 0 {
		return nil, fmt.Errorf("cloudgraph: no principals/roles/resources found")
	}
	sort.Strings(g.Nodes)
	sort.SliceStable(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		if g.Edges[i].To != g.Edges[j].To {
			return g.Edges[i].To < g.Edges[j].To
		}
		return g.Edges[i].Action < g.Edges[j].Action
	})
	g.adj = map[string][]Edge{}
	for _, e := range g.Edges {
		g.adj[key(e.From)] = append(g.adj[key(e.From)], e)
	}
	return g, nil
}

func parseObject(g *Graph, m map[string]any) {
	// Generic {nodes, edges}.
	if _, ok := m["nodes"]; ok {
		for _, n := range anyList(m["nodes"]) {
			switch v := n.(type) {
			case string:
				g.addNode(v)
			case map[string]any:
				g.addNode(str(v, "id", "name", "label", "arn"))
			}
		}
	}
	if _, ok := m["edges"]; ok {
		for _, e := range anyList(m["edges"]) {
			em, ok := e.(map[string]any)
			if !ok {
				continue
			}
			from := str(em, "from", "src", "source", "principal", "subject")
			to := str(em, "to", "dst", "target", "resource", "role")
			action := str(em, "action", "permission", "kind", "type", "label")
			g.addEdge(from, to, action, str(em, "kind", "type"))
		}
		return
	}
	// Kubernetes RoleBinding/ClusterRoleBinding or Role/ClusterRole list/object.
	kind := str(m, "kind")
	if kind == "List" {
		if items := anyList(m["items"]); items != nil {
			for _, it := range items {
				if im, ok := it.(map[string]any); ok {
					parseObject(g, im)
				}
			}
		}
		return
	}
	if strings.Contains(strings.ToLower(kind), "rolebinding") {
		roleRef, _ := m["roleRef"].(map[string]any)
		roleName := str(roleRef, "name")
		if roleName == "" {
			roleName = "role:unknown"
		} else {
			roleName = "role:" + roleName
		}
		ns := ""
		if meta, ok := m["metadata"].(map[string]any); ok {
			ns = str(meta, "namespace")
		}
		for _, subj := range anyList(m["subjects"]) {
			sm, ok := subj.(map[string]any)
			if !ok {
				continue
			}
			principal := str(sm, "kind", "name")
			name := str(sm, "name")
			if name != "" {
				principal = strings.ToLower(str(sm, "kind", "name")) + ":" + name
			}
			g.addEdge(principal, roleName, "bind", "rolebinding")
			if ns != "" {
				g.addEdge(principal, "namespace:"+ns, "access", "namespace")
			} else {
				g.addEdge(principal, "cluster:cluster", "access", "cluster")
			}
		}
		return
	}
	if strings.Contains(strings.ToLower(kind), "role") && m["rules"] != nil {
		roleName := "role:" + str(metadataOf(m), "name")
		for _, r := range anyList(m["rules"]) {
			rm, ok := r.(map[string]any)
			if !ok {
				continue
			}
			verbs := strList(rm["verbs"])
			resources := strList(rm["resources"])
			for _, verb := range verbs {
				for _, res := range resources {
					g.addEdge(roleName, "action:"+strings.ToLower(verb)+":"+strings.ToLower(res), verb, "rbac")
				}
			}
		}
		return
	}
	// AWS IAM policy document attached to a principal or standalone policy.
	principal := str(m, "Principal", "principal", "user", "userName", "role", "roleName", "roleArn", "principalId", "member")
	if principal != "" {
		principal = normalizePrincipal(principal)
		if stmt, ok := m["Statement"]; ok {
			parseStatements(g, principal, stmt)
			return
		}
		if pol, ok := m["policy"].(map[string]any); ok {
			parseStatements(g, principal, pol["Statement"])
			return
		}
		if doc, ok := m["PolicyDocument"].(map[string]any); ok {
			parseStatements(g, principal, doc["Statement"])
			return
		}
	}
	// GCP/Azure bindings.
	if bindings := anyList(m["bindings"]); bindings != nil {
		resource := str(m, "resource", "scope", "project", "subscription")
		if resource != "" {
			resource = "resource:" + resource
		}
		for _, b := range bindings {
			bm, ok := b.(map[string]any)
			if !ok {
				continue
			}
			role := str(bm, "role", "roleDefinitionName")
			if role != "" {
				role = "role:" + role
			}
			members := strList(bm["members"])
			if len(members) == 0 {
				if p := str(bm, "member", "principal", "principalId"); p != "" {
					members = []string{p}
				}
			}
			for _, member := range members {
				p := normalizePrincipal(member)
				g.addEdge(p, role, "role", "binding")
				if resource != "" {
					g.addEdge(role, resource, "access", "resource")
				}
				for _, action := range strList(bm["actions"]) {
					g.addEdge(p, "action:"+action, action, "permission")
				}
			}
		}
		return
	}
	// Azure roleAssignments / assignments.
	if assignments := anyList(m["assignments"]); assignments != nil {
		for _, a := range assignments {
			am, ok := a.(map[string]any)
			if !ok {
				continue
			}
			p := normalizePrincipal(str(am, "principalId", "principalName", "principal", "member", "user"))
			role := str(am, "roleDefinitionName", "role", "roleName")
			scope := str(am, "scope", "resource", "subscriptionId", "resourceGroup")
			if role != "" {
				role = "role:" + role
			}
			if scope != "" {
				scope = "resource:" + scope
			}
			g.addEdge(p, role, "role", "role_assignment")
			if scope != "" {
				g.addEdge(role, scope, "access", "scope")
			}
		}
		return
	}
	// Single statement / policy: {"Action": ...}
	if _, ok := m["Action"]; ok {
		p := str(m, "principal", "Principal", "role", "roleArn")
		if p == "" {
			p = "principal:unknown"
		}
		parseStatements(g, normalizePrincipal(p), m)
		return
	}
	// Direct principal->actions->resources object.
	if principal != "" {
		p := normalizePrincipal(principal)
		for _, action := range strList(m["actions"]) {
			g.addEdge(p, "action:"+action, action, "permission")
		}
		for _, res := range strList(m["resources"]) {
			g.addEdge(p, "resource:"+res, "resource", "permission")
		}
	}
}

func metadataOf(m map[string]any) map[string]any {
	if meta, ok := m["metadata"].(map[string]any); ok {
		return meta
	}
	return map[string]any{}
}

func normalizePrincipal(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "principal:unknown"
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "principal:") || strings.HasPrefix(low, "user:") || strings.HasPrefix(low, "role:") || strings.HasPrefix(low, "serviceaccount:") || strings.HasPrefix(low, "group:") {
		return s
	}
	return "principal:" + s
}

func parseStatements(g *Graph, principal string, stmt any) {
	var list []any
	switch x := stmt.(type) {
	case []any:
		list = x
	case map[string]any:
		list = []any{x}
	default:
		return
	}
	for _, st := range list {
		sm, ok := st.(map[string]any)
		if !ok {
			continue
		}
		actions := strList(sm["Action"])
		if len(actions) == 0 {
			actions = strList(sm["actions"])
		}
		resources := strList(sm["Resource"])
		if len(resources) == 0 {
			resources = strList(sm["resources"])
		}
		if len(resources) == 0 {
			resources = []string{"*"}
		}
		for _, action := range actions {
			action = strings.TrimSpace(action)
			if action == "" {
				continue
			}
			actionNode := "action:" + strings.ToLower(action)
			g.addEdge(principal, actionNode, action, "permission")
			for _, res := range resources {
				g.addEdge(actionNode, "resource:"+res, action, "resource")
				if res != "*" {
					g.addEdge(principal, "resource:"+res, action, "resource")
				}
			}
		}
	}
}

func (g *Graph) resolve(name string) string {
	if g.lower == nil {
		g.lower = map[string]string{}
		for _, n := range g.Nodes {
			g.lower[key(n)] = n
		}
	}
	k := key(name)
	if v, ok := g.lower[k]; ok {
		return v
	}
	// Try common prefixes (principal:/user:/role:/action:/resource:).
	for _, pref := range []string{"principal:", "user:", "role:", "serviceaccount:", "action:", "resource:"} {
		if v, ok := g.lower[pref+k]; ok {
			return v
		}
	}
	for lk, v := range g.lower {
		if strings.HasSuffix(lk, ":"+k) || strings.HasSuffix(lk, "/"+k) {
			return v
		}
	}
	if i := strings.Index(k, ":"); i > 0 {
		bare := k[i+1:]
		for _, pref := range []string{"principal:", "user:", "role:", "serviceaccount:", "action:", "resource:"} {
			if v, ok := g.lower[pref+bare]; ok {
				return v
			}
		}
	}
	return ""
}

func (g *Graph) ensureAdj() {
	if g.adj != nil && g.lower != nil {
		return
	}
	g.adj = map[string][]Edge{}
	g.lower = map[string]string{}
	for _, n := range g.Nodes {
		g.lower[key(n)] = n
	}
	for _, e := range g.Edges {
		g.adj[key(e.From)] = append(g.adj[key(e.From)], e)
	}
}

func (g *Graph) paths(from, to, permission string, maxDepth int, filterAction bool) []Path {
	if g == nil {
		return nil
	}
	g.ensureAdj()
	if maxDepth <= 0 || maxDepth > 16 {
		maxDepth = 8
	}
	start := g.resolve(from)
	var goal string
	if to != "" {
		goal = g.resolve(to)
	}
	if start == "" || (to != "" && goal == "") {
		return nil
	}
	type qitem struct {
		node    string
		nodes   []string
		actions []string
	}
	queue := []qitem{{node: start, nodes: []string{start}}}
	visited := map[string]int{key(start): 0}
	var out []Path
	bestDepth := -1
	for len(queue) > 0 && len(out) < 20 {
		cur := queue[0]
		queue = queue[1:]
		depth := len(cur.nodes) - 1
		if bestDepth >= 0 && depth > bestDepth {
			break
		}
		reached := false
		if goal != "" {
			reached = key(cur.node) == key(goal)
		} else if depth > 0 && permission != "" {
			last := cur.actions[len(cur.actions)-1]
			reached = globToMatch(permission, last)
		} else if depth > 0 && strings.HasPrefix(key(cur.node), "action:") {
			reached = true
		}
		if reached && depth > 0 {
			// When a permission filter is given, also require every traversed action to match or last action match.
			if permission == "" || !filterAction || len(cur.actions) == 0 || globToMatch(permission, cur.actions[len(cur.actions)-1]) {
				bestDepth = depth
				out = append(out, Path{Nodes: append([]string(nil), cur.nodes...), Actions: append([]string(nil), cur.actions...)})
				continue
			}
		}
		if depth >= maxDepth {
			continue
		}
		for _, e := range g.adj[key(cur.node)] {
			if permission != "" && filterAction && !globToMatch(permission, e.Action) && !strings.HasPrefix(key(e.To), "role:") && !strings.HasPrefix(key(e.To), "resource:") {
				// Keep role/resource hops but skip mismatched permission edges.
				if strings.HasPrefix(key(cur.node), "action:") || strings.HasPrefix(key(e.To), "action:") {
					continue
				}
			}
			if seen, ok := visited[key(e.To)]; ok && seen < depth+1 {
				continue
			}
			if containsKey(cur.nodes, e.To) {
				continue
			}
			visited[key(e.To)] = depth + 1
			queue = append(queue, qitem{
				node:    e.To,
				nodes:   append(append([]string(nil), cur.nodes...), e.To),
				actions: append(append([]string(nil), cur.actions...), e.Action),
			})
		}
	}
	return out
}

func containsKey(nodes []string, target string) bool {
	tk := key(target)
	for _, n := range nodes {
		if key(n) == tk {
			return true
		}
	}
	return false
}

// ShortestPaths returns bounded shortest paths as node lists.
func (g *Graph) ShortestPaths(from, to string, maxDepth int) [][]string {
	ps := g.paths(from, to, "", maxDepth, false)
	out := make([][]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Nodes)
	}
	return out
}

// PermissionPaths returns paths constrained to an action/permission pattern.
func (g *Graph) PermissionPaths(from, to, permission string, maxDepth int) []Path {
	return g.paths(from, to, permission, maxDepth, true)
}

func LoadFile(path string) (*Graph, error) {
	data, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, err
	}
	return ParseJSON(data)
}

// ShortestPaths parses data and returns node-list shortest paths.
func ShortestPaths(data []byte, from, to string, maxDepth int) ([][]string, error) {
	g, err := ParseJSON(data)
	if err != nil {
		return nil, err
	}
	return g.ShortestPaths(from, to, maxDepth), nil
}

// ShortestPathsFile parses path and returns node-list shortest paths.
func ShortestPathsFile(path, from, to string, maxDepth int) ([][]string, error) {
	g, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	return g.ShortestPaths(from, to, maxDepth), nil
}

// PermissionPaths parses data and returns action-filtered shortest paths.
func PermissionPaths(data []byte, from, to, permission string, maxDepth int) ([]Path, error) {
	g, err := ParseJSON(data)
	if err != nil {
		return nil, err
	}
	return g.PermissionPaths(from, to, permission, maxDepth), nil
}

// PermissionPathsFile parses path and returns action-filtered shortest paths.
func PermissionPathsFile(path, from, to, permission string, maxDepth int) ([]Path, error) {
	g, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	return g.PermissionPaths(from, to, permission, maxDepth), nil
}
