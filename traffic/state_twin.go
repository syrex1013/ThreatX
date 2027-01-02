package traffic

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// StateTwinNode is one observed node of the per-task application/auth state
// transition graph: (host, method, path_template, role, status_class).
type StateTwinNode struct {
	ID             string    `json:"id"`
	Host           string    `json:"host"`
	Method         string    `json:"method"`
	PathTemplate   string    `json:"path_template"`
	Role           string    `json:"role"`
	StatusClass    string    `json:"status_class"`
	Statuses       []int     `json:"statuses,omitempty"`
	StateMutating  bool      `json:"state_mutating"`
	Observed       int       `json:"observed"`
	Identifiers    []string  `json:"identifiers,omitempty"`
	IdentifierKeys []string  `json:"identifier_keys,omitempty"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
}

// StateTwinTransition is one causal edge between two observed nodes.
type StateTwinTransition struct {
	From              string   `json:"from"`
	To                string   `json:"to"`
	Role              string   `json:"role,omitempty"`
	SharedIdentifiers []string `json:"shared_identifiers,omitempty"`
	Precondition      string   `json:"precondition,omitempty"`
	StateMutating     bool     `json:"state_mutating"`
	Observed          int      `json:"observed"`
	Untested          bool     `json:"untested,omitempty"`
	Reason            string   `json:"reason,omitempty"`
}

// StateTwinLifecycle summarizes one object identifier category across endpoints.
type StateTwinLifecycle struct {
	Object             string   `json:"object"`
	CreateEndpoints    []string `json:"create_endpoints,omitempty"`
	ReadEndpoints      []string `json:"read_endpoints,omitempty"`
	UpdateEndpoints    []string `json:"update_endpoints,omitempty"`
	DeleteEndpoints    []string `json:"delete_endpoints,omitempty"`
	DistinctValues     int      `json:"distinct_values"`
	UntestedOperations []string `json:"untested_operations,omitempty"`
}

type StateTwinSummary struct {
	Nodes         int      `json:"nodes"`
	Transitions   int      `json:"transitions"`
	MutatingNodes int      `json:"mutating_nodes"`
	Roles         []string `json:"roles"`
	Hosts         []string `json:"hosts"`
	Untested      int      `json:"untested_transitions"`
}

// TwinExchange is one request/response observed for the state twin.
type TwinExchange struct {
	Method          string
	URL             string
	RequestHeaders  map[string]string
	RequestBody     string
	ResponseStatus  int
	ResponseHeaders map[string]string
	ResponseBody    string
	Role            string
	SessionID       string
	Timestamp       time.Time
}

// StateTwinExchangeFromPassive converts a passive proxy exchange.
func StateTwinExchangeFromPassive(ex PassiveExchange) TwinExchange {
	h := func(in http.Header) map[string]string {
		out := map[string]string{}
		for k, vs := range in {
			if len(vs) > 0 {
				out[k] = vs[0]
			}
		}
		return out
	}
	return TwinExchange{
		Method: ex.Method, URL: ex.URL, RequestHeaders: h(ex.RequestHeaders), RequestBody: string(ex.RequestBody),
		ResponseStatus: ex.ResponseStatus, ResponseHeaders: h(ex.ResponseHeaders), ResponseBody: string(ex.ResponseBody),
		Timestamp: time.Now(),
	}
}

// StateTwinExchangeFromSchema converts a recorded SchemaRecord.
func StateTwinExchangeFromSchema(rec SchemaRecord) TwinExchange {
	first := func(m map[string][]string) map[string]string {
		out := map[string]string{}
		for k, vs := range m {
			if len(vs) > 0 {
				out[k] = vs[0]
			}
		}
		return out
	}
	return TwinExchange{
		Method: rec.Method, URL: rec.URL, RequestHeaders: first(rec.RequestHeaders), RequestBody: rec.RequestBody,
		ResponseStatus: rec.ResponseStatus, ResponseHeaders: first(rec.ResponseHeaders), ResponseBody: rec.ResponseBody,
		Timestamp: time.Now(),
	}
}

type twinTaskGraph struct {
	mu            sync.RWMutex
	nodes         map[string]*StateTwinNode
	edges         map[string]*StateTwinTransition
	lastBySession map[string]string
	identValues   map[string]map[string]bool // identifier key -> values
}

// StateTwinStore is the per-task incremental directed state-transition store.
type StateTwinStore struct {
	mu    sync.RWMutex
	tasks map[int64]*twinTaskGraph
}

// NewStateTwinStore creates an empty state twin store.
func NewStateTwinStore() *StateTwinStore {
	return &StateTwinStore{tasks: map[int64]*twinTaskGraph{}}
}

// DefaultStateTwinStore is the process-wide store used by the traffic proxy.
var DefaultStateTwinStore = NewStateTwinStore()

func (s *StateTwinStore) graph(taskID int64) *twinTaskGraph {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tasks == nil {
		s.tasks = map[int64]*twinTaskGraph{}
	}
	g := s.tasks[taskID]
	if g == nil {
		g = &twinTaskGraph{nodes: map[string]*StateTwinNode{}, edges: map[string]*StateTwinTransition{}, lastBySession: map[string]string{}, identValues: map[string]map[string]bool{}}
		s.tasks[taskID] = g
	}
	return g
}

var (
	twinUUIDRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	twinHexRe      = regexp.MustCompile(`^[0-9a-fA-F]{8,64}$`)
	twinDigitsRe   = regexp.MustCompile(`^\d{1,18}$`)
	twinIDKeyHints = []string{"id", "order", "payment", "session", "account", "tenant", "user", "invoice", "cart", "item", "token", "state", "status"}
)

func twinStatusClass(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500:
		return "5xx"
	}
	return "unknown"
}

func twinRole(ex TwinExchange) string {
	if r := strings.TrimSpace(ex.Role); r != "" {
		return r
	}
	auth := ex.RequestHeaders["Authorization"]
	if auth == "" {
		auth = ex.RequestHeaders["authorization"]
	}
	cookie := ex.RequestHeaders["Cookie"]
	if cookie == "" {
		cookie = ex.RequestHeaders["cookie"]
	}
	if auth != "" || cookie != "" {
		return "authenticated"
	}
	return "unauth"
}

func twinSessionID(ex TwinExchange) string {
	if strings.TrimSpace(ex.SessionID) != "" {
		return strings.TrimSpace(ex.SessionID)
	}
	raw := ex.RequestHeaders["Cookie"]
	if raw == "" {
		raw = ex.RequestHeaders["cookie"]
	}
	if raw == "" {
		raw = ex.RequestHeaders["Authorization"]
	}
	if raw == "" {
		raw = ex.RequestHeaders["authorization"]
	}
	if raw == "" {
		return "anon"
	}
	sum := sha256.Sum256([]byte(raw))
	return "sess:" + hex.EncodeToString(sum[:6])
}

func twinExtractJSON(prefix string, v any, ids map[string]bool, keys map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(k)
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			interesting := false
			for _, hint := range twinIDKeyHints {
				if lk == hint || strings.HasSuffix(lk, "_"+hint) || strings.HasSuffix(lk, "id") && hint == "id" {
					interesting = true
					break
				}
			}
			if interesting {
				keys[lk] = true
				switch tv := val.(type) {
				case string:
					if strings.TrimSpace(tv) != "" {
						ids[strings.ToLower(path)+"="+tv] = true
					}
				case float64:
					ids[strings.ToLower(path)+"="+strings.TrimSuffix(strings.TrimSuffix(jsonNumber(tv), ".0"), ".")] = true
				}
			}
			twinExtractJSON(path, val, ids, keys)
		}
	case []any:
		for _, val := range x {
			twinExtractJSON(prefix+"[]", val, ids, keys)
		}
	}
}

func jsonNumber(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func twinExtractIdentifiers(ex TwinExchange) ([]string, []string) {
	ids := map[string]bool{}
	keys := map[string]bool{}
	u, err := url.Parse(strings.TrimSpace(ex.URL))
	if err == nil {
		for i, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
			if seg == "" {
				continue
			}
			if twinDigitsRe.MatchString(seg) || twinUUIDRe.MatchString(seg) || twinHexRe.MatchString(seg) {
				ids["path_segment_"+itoaTwin(i)+"="+strings.ToLower(seg)] = true
				keys["path_id"] = true
			}
		}
		for k, vs := range u.Query() {
			lk := strings.ToLower(k)
			for _, v := range vs {
				if strings.Contains(lk, "id") || strings.Contains(lk, "session") || strings.Contains(lk, "order") || strings.Contains(lk, "payment") || twinDigitsRe.MatchString(v) || twinUUIDRe.MatchString(v) {
					ids[lk+"="+strings.ToLower(v)] = true
					keys[lk] = true
				}
			}
		}
	}
	for _, raw := range []string{ex.RequestBody, ex.ResponseBody} {
		trim := strings.TrimSpace(raw)
		if trim == "" || !strings.HasPrefix(trim, "{") && !strings.HasPrefix(trim, "[") {
			continue
		}
		var doc any
		if json.Unmarshal([]byte(trim), &doc) == nil {
			twinExtractJSON("", doc, ids, keys)
		}
	}
	outIDs := make([]string, 0, len(ids))
	for id := range ids {
		outIDs = append(outIDs, id)
	}
	sort.Strings(outIDs)
	outKeys := make([]string, 0, len(keys))
	for k := range keys {
		outKeys = append(outKeys, k)
	}
	sort.Strings(outKeys)
	return outIDs, outKeys
}

func itoaTwin(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// Observe adds one exchange to a task's state twin graph.
func (s *StateTwinStore) Observe(taskID int64, ex TwinExchange) {
	if s == nil || taskID <= 0 || strings.TrimSpace(ex.URL) == "" {
		return
	}
	u, err := url.Parse(strings.TrimSpace(ex.URL))
	if err != nil || u.Hostname() == "" {
		return
	}
	method := strings.ToUpper(strings.TrimSpace(ex.Method))
	if method == "" {
		method = http.MethodGet
	}
	host := strings.ToLower(u.Hostname())
	path := u.Path
	if path == "" {
		path = "/"
	}
	template := normalizeSchemaPath(path)
	if template == "" {
		template = "/"
	}
	role := twinRole(ex)
	statusClass := twinStatusClass(ex.ResponseStatus)
	nodeID := host + "|" + method + "|" + template + "|" + role + "|" + statusClass
	mutating := method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE" || ex.ResponseStatus == 201 || ex.ResponseStatus == 202 || ex.ResponseStatus == 204
	ids, keys := twinExtractIdentifiers(ex)
	now := ex.Timestamp
	if now.IsZero() {
		now = time.Now()
	}
	g := s.graph(taskID)
	g.mu.Lock()
	defer g.mu.Unlock()
	n := g.nodes[nodeID]
	if n == nil {
		n = &StateTwinNode{ID: nodeID, Host: host, Method: method, PathTemplate: template, Role: role, StatusClass: statusClass, FirstSeen: now}
		g.nodes[nodeID] = n
	}
	n.Observed++
	n.LastSeen = now
	if ex.ResponseStatus > 0 && !containsInt(n.Statuses, ex.ResponseStatus) {
		n.Statuses = append(n.Statuses, ex.ResponseStatus)
		sort.Ints(n.Statuses)
	}
	if mutating {
		n.StateMutating = true
	}
	n.Identifiers = unionStrings(n.Identifiers, ids)
	n.IdentifierKeys = unionStrings(n.IdentifierKeys, keys)
	for _, key := range keys {
		if g.identValues[key] == nil {
			g.identValues[key] = map[string]bool{}
		}
		for _, id := range ids {
			if strings.HasPrefix(id, key+"=") {
				g.identValues[key][id] = true
			}
		}
	}
	sess := twinSessionID(ex)
	prevID := g.lastBySession[sess]
	if prevID != "" && prevID != nodeID {
		from := g.nodes[prevID]
		shared := intersectStrings(from.Identifiers, ids)
		reason := "session_sequence"
		if len(shared) > 0 {
			reason = "shared_identifier"
		}
		edgeKey := prevID + "->" + nodeID
		e := g.edges[edgeKey]
		if e == nil {
			e = &StateTwinTransition{From: prevID, To: nodeID, Role: role, StateMutating: from.StateMutating || mutating, Reason: reason}
			g.edges[edgeKey] = e
		}
		e.Observed++
		e.SharedIdentifiers = unionStrings(e.SharedIdentifiers, shared)
		if e.Precondition == "" {
			st := ""
			if len(from.Statuses) > 0 {
				st = itoaTwin(from.Statuses[len(from.Statuses)-1])
			}
			e.Precondition = from.Method + " " + from.PathTemplate + " status=" + st
		}
	}
	// Also link to prior nodes of the same host that share an identifier.
	for otherID, other := range g.nodes {
		if otherID == nodeID || otherID == prevID || other.Host != host {
			continue
		}
		shared := intersectStrings(other.Identifiers, ids)
		if len(shared) == 0 {
			continue
		}
		edgeKey := otherID + "->" + nodeID
		e := g.edges[edgeKey]
		if e == nil {
			e = &StateTwinTransition{From: otherID, To: nodeID, Role: role, StateMutating: other.StateMutating || mutating, Reason: "shared_identifier"}
			g.edges[edgeKey] = e
		}
		e.Observed++
		e.SharedIdentifiers = unionStrings(e.SharedIdentifiers, shared)
	}
	g.lastBySession[sess] = nodeID
}

func containsInt(xs []int, want int) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func unionStrings(a, b []string) []string {
	set := map[string]bool{}
	for _, x := range a {
		set[x] = true
	}
	for _, x := range b {
		if x != "" {
			set[x] = true
		}
	}
	out := make([]string, 0, len(set))
	for x := range set {
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

func intersectStrings(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	set := map[string]bool{}
	for _, x := range b {
		set[x] = true
	}
	var out []string
	for _, x := range a {
		if set[x] {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// Summary returns compact graph counts for a task.
func (s *StateTwinStore) Summary(taskID int64) StateTwinSummary {
	if s == nil || taskID <= 0 {
		return StateTwinSummary{}
	}
	g := s.graph(taskID)
	g.mu.RLock()
	defer g.mu.RUnlock()
	sum := StateTwinSummary{Nodes: len(g.nodes), Transitions: len(g.edges)}
	roles := map[string]bool{}
	hosts := map[string]bool{}
	for _, n := range g.nodes {
		if n.StateMutating {
			sum.MutatingNodes++
		}
		roles[n.Role] = true
		hosts[n.Host] = true
	}
	for r := range roles {
		sum.Roles = append(sum.Roles, r)
	}
	for h := range hosts {
		sum.Hosts = append(sum.Hosts, h)
	}
	sort.Strings(sum.Roles)
	sort.Strings(sum.Hosts)
	sum.Untested = len(s.untestedLocked(g))
	return sum
}

// Transitions returns observed transitions ordered by observed count desc.
func (s *StateTwinStore) Transitions(taskID int64, limit int) []StateTwinTransition {
	if s == nil || taskID <= 0 {
		return nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	g := s.graph(taskID)
	g.mu.RLock()
	out := make([]StateTwinTransition, 0, len(g.edges))
	for _, e := range g.edges {
		out = append(out, *e)
	}
	g.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Observed != out[j].Observed {
			return out[i].Observed > out[j].Observed
		}
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *StateTwinStore) untestedLocked(g *twinTaskGraph) []StateTwinTransition {
	var out []StateTwinTransition
	followups := []string{http.MethodGet, http.MethodPatch, http.MethodDelete}
	for _, n := range g.nodes {
		if !n.StateMutating {
			continue
		}
		for _, m := range followups {
			if m == n.Method {
				continue
			}
			candidateID := n.Host + "|" + m + "|" + n.PathTemplate + "|" + n.Role + "|"
			tested := false
			for id := range g.nodes {
				if strings.HasPrefix(id, candidateID) {
					tested = true
					break
				}
			}
			if tested {
				continue
			}
			out = append(out, StateTwinTransition{
				From: n.ID, To: n.Host + "|" + m + "|" + n.PathTemplate + "|" + n.Role + "|*",
				Role: n.Role, StateMutating: n.StateMutating, Untested: true,
				Reason:       "state-mutating endpoint has no observed follow-up " + m + " on the same object template",
				Precondition: n.Method + " " + n.PathTemplate + " observed (" + n.StatusClass + ")",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

// UntestedSkips returns candidate workflow transitions not yet observed.
func (s *StateTwinStore) UntestedSkips(taskID int64, limit int) []StateTwinTransition {
	if s == nil || taskID <= 0 {
		return nil
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	g := s.graph(taskID)
	g.mu.RLock()
	out := s.untestedLocked(g)
	g.mu.RUnlock()
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ObjectLifecycle summarizes create/read/update/delete coverage per identifier class.
func (s *StateTwinStore) ObjectLifecycle(taskID int64) []StateTwinLifecycle {
	if s == nil || taskID <= 0 {
		return nil
	}
	g := s.graph(taskID)
	g.mu.RLock()
	defer g.mu.RUnlock()
	byObj := map[string]*StateTwinLifecycle{}
	get := func(obj string) *StateTwinLifecycle {
		if byObj[obj] == nil {
			byObj[obj] = &StateTwinLifecycle{Object: obj}
		}
		return byObj[obj]
	}
	for _, n := range g.nodes {
		for _, key := range n.IdentifierKeys {
			obj := key
			if obj == "path_id" || obj == "id" {
				obj = "resource"
			}
			lc := get(obj)
			ep := n.Method + " " + n.PathTemplate
			switch n.Method {
			case "POST":
				lc.CreateEndpoints = unionStrings(lc.CreateEndpoints, []string{ep})
			case "GET":
				lc.ReadEndpoints = unionStrings(lc.ReadEndpoints, []string{ep})
			case "PUT", "PATCH":
				lc.UpdateEndpoints = unionStrings(lc.UpdateEndpoints, []string{ep})
			case "DELETE":
				lc.DeleteEndpoints = unionStrings(lc.DeleteEndpoints, []string{ep})
			}
		}
	}
	for obj, vals := range g.identValues {
		lc := byObj[obj]
		if lc == nil && obj == "path_id" {
			lc = byObj["resource"]
		}
		if lc != nil {
			lc.DistinctValues = len(vals)
		}
	}
	var out []StateTwinLifecycle
	for _, lc := range byObj {
		if len(lc.CreateEndpoints) > 0 && len(lc.ReadEndpoints) == 0 {
			lc.UntestedOperations = append(lc.UntestedOperations, "read_after_create")
		}
		if len(lc.CreateEndpoints) > 0 && len(lc.UpdateEndpoints) == 0 {
			lc.UntestedOperations = append(lc.UntestedOperations, "update_after_create")
		}
		if len(lc.CreateEndpoints) > 0 && len(lc.DeleteEndpoints) == 0 {
			lc.UntestedOperations = append(lc.UntestedOperations, "delete_after_create")
		}
		out = append(out, *lc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Object < out[j].Object })
	return out
}

// ObservePassive feeds a passive proxy exchange into the task's twin.
func (s *StateTwinStore) ObservePassive(taskID int64, ex PassiveExchange) {
	s.Observe(taskID, StateTwinExchangeFromPassive(ex))
}

// ObserveSchema feeds a recorded schema exchange into the task's twin.
func (s *StateTwinStore) ObserveSchema(taskID int64, rec SchemaRecord) {
	s.Observe(taskID, StateTwinExchangeFromSchema(rec))
}
