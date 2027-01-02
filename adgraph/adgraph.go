// Package adgraph reads offline AD/LDAP/BloodHound JSON exports and answers
// shortest-path permission queries. Read-only; no network or directory access.
package adgraph

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

type Path struct {
	Nodes []string `json:"nodes"`
	Edges []string `json:"edges"`
}

type Graph struct {
	Nodes []string `json:"nodes"`
	Edges []Edge   `json:"edges"`
	adj   map[string][]Edge
	lower map[string]string
}

var bloodhoundRelations = map[string]bool{
	"memberof": true, "adminTo": true, "adminto": true, "hassession": true, "canrdp": true,
	"canpsremote": true, "executeDCOM": true, "executedcom": true, "genericall": true,
	"genericwrite": true, "writeowner": true, "writedacl": true, "owned": true,
	"allExtendedRights": true, "allextendedrights": true, "dcsync": true, "getchanges": true,
	"getchangesall": true, "forcechangepassword": true, "addmember": true, "addkeycredentiallink": true,
	"sqladmin": true, "canpurge": true, "contains": true, "gpLink": true, "gplink": true,
	"trustedby": true, "allowedtodelegate": true, "allowedToAct": true, "fiveminutes": true,
}

func normName(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "@"); i > 0 {
		// Keep the full name for display; matching fallback also uses the SAM prefix.
		_ = i
	}
	return s
}

func nodeKey(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func newGraph() *Graph {
	return &Graph{adj: map[string][]Edge{}, lower: map[string]string{}}
}

func (g *Graph) addNode(name string) string {
	name = normName(name)
	if name == "" {
		return ""
	}
	k := nodeKey(name)
	if existing, ok := g.lower[k]; ok {
		return existing
	}
	g.lower[k] = name
	g.Nodes = append(g.Nodes, name)
	return name
}

func (g *Graph) addEdge(from, to, kind string) {
	from, to = g.addNode(from), g.addNode(to)
	if from == "" || to == "" || nodeKey(from) == nodeKey(to) {
		return
	}
	e := Edge{From: from, To: to, Kind: strings.TrimSpace(kind)}
	if e.Kind == "" {
		e.Kind = "editable"
	}
	g.Edges = append(g.Edges, e)
	g.adj[nodeKey(from)] = append(g.adj[nodeKey(from)], e)
}

func strVal(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch x := v.(type) {
			case string:
				if strings.TrimSpace(x) != "" {
					return x
				}
			case float64:
				return fmt.Sprintf("%.0f", x)
			}
		}
	}
	return ""
}

func objID(m map[string]any) string {
	if p, ok := m["Properties"].(map[string]any); ok {
		if v := strVal(p, "objectid", "ObjectID", "name", "Name"); v != "" {
			return v
		}
	}
	if p, ok := m["properties"].(map[string]any); ok {
		if v := strVal(p, "objectid", "objectId", "name"); v != "" {
			return v
		}
	}
	return strVal(m, "objectid", "objectId", "ObjectID", "id", "sid", "dn", "name", "Name", "label")
}

// ParseJSON parses BloodHound/SharpHound/generic JSON into a graph.
func ParseJSON(data []byte) (*Graph, error) {
	trim := strings.TrimSpace(string(data))
	if trim == "" {
		return nil, fmt.Errorf("adgraph: empty input")
	}
	var doc any
	if err := json.Unmarshal([]byte(trim), &doc); err != nil {
		return nil, fmt.Errorf("adgraph: invalid json: %w", err)
	}
	g := newGraph()
	// Wrapper: {nodes,edges} or {data:{nodes,edges}}.
	if m, ok := doc.(map[string]any); ok {
		if d, ok := m["data"].(map[string]any); ok {
			if _, ok := d["nodes"]; ok {
				m = d
			}
		}
		if _, hasNodes := m["nodes"]; hasNodes {
			if _, hasEdges := m["edges"]; hasEdges {
				parseGraphObject(g, m)
				finalize(g)
				return g, nil
			}
		}
	}
	// BloodHound array or {data:[...]}.
	var objs []map[string]any
	switch x := doc.(type) {
	case []any:
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				objs = append(objs, m)
			}
		}
	case map[string]any:
		if arr, ok := x["data"].([]any); ok {
			for _, item := range arr {
				if m, ok := item.(map[string]any); ok {
					objs = append(objs, m)
				}
			}
		} else if arr, ok := x["objects"].([]any); ok {
			for _, item := range arr {
				if m, ok := item.(map[string]any); ok {
					objs = append(objs, m)
				}
			}
		} else {
			objs = append(objs, x)
		}
	case []map[string]any:
		objs = x
	default:
		return nil, fmt.Errorf("adgraph: unsupported JSON shape")
	}
	for _, obj := range objs {
		from := objID(obj)
		if from == "" {
			continue
		}
		g.addNode(from)
		// Embedded relationship arrays (BloodHound object style).
		for k, v := range obj {
			if k == "Properties" || k == "properties" || k == "Aces" || k == "aces" {
				continue
			}
			arr, ok := v.([]any)
			if !ok {
				continue
			}
			for _, item := range arr {
				switch t := item.(type) {
				case string:
					g.addEdge(from, t, k)
				case map[string]any:
					to := objID(t)
					if to == "" {
						continue
					}
					kind := k
					if rk := strVal(t, "kind", "type", "rel", "relationship"); rk != "" {
						kind = rk
					}
					g.addEdge(from, to, kind)
				}
			}
		}
		// Generic edge list inside object.
		if to := strVal(obj, "to", "dst", "target", "To"); to != "" {
			kind := strVal(obj, "kind", "type", "rel", "relationship", "label")
			g.addEdge(from, to, kind)
		}
	}
	finalize(g)
	if len(g.Nodes) == 0 {
		return nil, fmt.Errorf("adgraph: no nodes found")
	}
	return g, nil
}

func parseGraphObject(g *Graph, m map[string]any) {
	if nodes, ok := m["nodes"].([]any); ok {
		for _, n := range nodes {
			switch x := n.(type) {
			case string:
				g.addNode(x)
			case map[string]any:
				if id := objID(x); id != "" {
					g.addNode(id)
				}
			}
		}
	}
	if edges, ok := m["edges"].([]any); ok {
		for _, e := range edges {
			em, ok := e.(map[string]any)
			if !ok {
				continue
			}
			from := strVal(em, "from", "src", "source", "start", "From")
			to := strVal(em, "to", "dst", "target", "end", "To")
			kind := strVal(em, "kind", "type", "rel", "relationship", "label", "action")
			g.addEdge(from, to, kind)
		}
	}
}

func finalize(g *Graph) {
	sort.Strings(g.Nodes)
	// Sort edges deterministically while keeping insertion adjacency rebuilt.
	sort.SliceStable(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		if g.Edges[i].To != g.Edges[j].To {
			return g.Edges[i].To < g.Edges[j].To
		}
		return g.Edges[i].Kind < g.Edges[j].Kind
	})
	g.adj = map[string][]Edge{}
	for _, e := range g.Edges {
		g.adj[nodeKey(e.From)] = append(g.adj[nodeKey(e.From)], e)
	}
}

func (g *Graph) resolve(name string) string {
	k := nodeKey(name)
	if v, ok := g.lower[k]; ok {
		return v
	}
	// Fallback: match unique suffix (SAM account before @, CN=..., or principal name).
	for lk, v := range g.lower {
		if strings.HasSuffix(lk, "\\"+k) || strings.HasPrefix(lk, k+"@") || strings.HasSuffix(lk, "@"+k) || strings.Contains(lk, "="+k+")") || strings.Contains(lk, "cn="+k) {
			return v
		}
	}
	return ""
}

func (g *Graph) ensureAdj() {
	if g.adj != nil {
		return
	}
	g.adj = map[string][]Edge{}
	g.lower = map[string]string{}
	for _, n := range g.Nodes {
		g.lower[nodeKey(n)] = n
	}
	for _, e := range g.Edges {
		g.adj[nodeKey(e.From)] = append(g.adj[nodeKey(e.From)], e)
	}
}

// ShortestPaths returns bounded simple shortest paths (all at minimal depth, up to 20).
func (g *Graph) ShortestPaths(from, to string, maxDepth int) []Path {
	if g == nil {
		return nil
	}
	g.ensureAdj()
	if maxDepth <= 0 || maxDepth > 16 {
		maxDepth = 8
	}
	start, goal := g.resolve(from), g.resolve(to)
	if start == "" || goal == "" {
		return nil
	}
	type qitem struct {
		node  string
		nodes []string
		edges []string
	}
	queue := []qitem{{node: start, nodes: []string{start}}}
	visitedDepth := map[string]int{nodeKey(start): 0}
	var out []Path
	bestDepth := -1
	for len(queue) > 0 && len(out) < 20 {
		cur := queue[0]
		queue = queue[1:]
		depth := len(cur.edges)
		if bestDepth >= 0 && depth > bestDepth {
			break
		}
		if nodeKey(cur.node) == nodeKey(goal) && depth > 0 {
			bestDepth = depth
			out = append(out, Path{Nodes: append([]string(nil), cur.nodes...), Edges: append([]string(nil), cur.edges...)})
			continue
		}
		if depth >= maxDepth {
			continue
		}
		for _, e := range g.adj[nodeKey(cur.node)] {
			next := nodeKey(e.To)
			if d, seen := visitedDepth[next]; seen && d < depth+1 {
				continue
			}
			if !visitedDepthContains(cur.nodes, e.To) {
				visitedDepth[next] = depth + 1
				queue = append(queue, qitem{
					node:  e.To,
					nodes: append(append([]string(nil), cur.nodes...), e.To),
					edges: append(append([]string(nil), cur.edges...), e.Kind),
				})
			}
		}
	}
	return out
}

func visitedDepthContains(nodes []string, target string) bool {
	for _, n := range nodes {
		if nodeKey(n) == nodeKey(target) {
			return true
		}
	}
	return false
}

// ShortestPathStrings returns paths as node lists for compact tool output.
func (g *Graph) ShortestPathStrings(from, to string, maxDepth int) [][]string {
	paths := g.ShortestPaths(from, to, maxDepth)
	out := make([][]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, p.Nodes)
	}
	return out
}

// LoadFile parses an AD/BloodHound JSON file.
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
	return g.ShortestPathStrings(from, to, maxDepth), nil
}

// ShortestPathsFile parses path and returns node-list shortest paths.
func ShortestPathsFile(path, from, to string, maxDepth int) ([][]string, error) {
	g, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	return g.ShortestPathStrings(from, to, maxDepth), nil
}
