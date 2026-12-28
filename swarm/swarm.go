// Package swarm implements a distributed worker-fleet coordinator, scheduled
// re-scan queue, endpoint drift detection and signed new-asset webhook triggers.
package swarm

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Node is a registered worker host/agent.
type Node struct {
	ID            string            `json:"id"`
	URL           string            `json:"url,omitempty"`
	Capacity      int               `json:"capacity"`
	Labels        map[string]string `json:"labels,omitempty"`
	LastHeartbeat time.Time         `json:"last_heartbeat"`
	RegisteredAt  time.Time         `json:"registered_at"`
}

// Assignment maps a task to a node lease.
type Assignment struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	NodeID    string    `json:"node_id"`
	Priority  int       `json:"priority"`
	Reason    string    `json:"reason,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	Done      bool      `json:"done"`
}

// Schedule is a periodic monitoring/re-scan entry.
type Schedule struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Targets         []string  `json:"targets"`
	IntervalSeconds int       `json:"interval_seconds"`
	TaskTemplate    string    `json:"task_template,omitempty"`
	Priority        int       `json:"priority,omitempty"`
	Enabled         bool      `json:"enabled"`
	LastRun         time.Time `json:"last_run,omitempty"`
	NextRun         time.Time `json:"next_run,omitempty"`
	Runs            int       `json:"runs"`
}

// EndpointFingerprint is a normalized endpoint signature.
type EndpointFingerprint struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	Status      int    `json:"status,omitempty"`
	BodyHash    string `json:"body_hash,omitempty"`
	HeaderHash  string `json:"header_hash,omitempty"`
	ContentType string `json:"content_type,omitempty"`
}

// Drift describes endpoint changes between two snapshots.
type Drift struct {
	Added   []EndpointFingerprint `json:"added,omitempty"`
	Removed []EndpointFingerprint `json:"removed,omitempty"`
	Changed []DriftChange         `json:"changed,omitempty"`
}

type DriftChange struct {
	Before EndpointFingerprint `json:"before"`
	After  EndpointFingerprint `json:"after"`
	Fields []string            `json:"fields"`
}

// TriggerResult is the result of a signed webhook new-asset ingestion.
type TriggerResult struct {
	Accepted bool     `json:"accepted"`
	Assets   []string `json:"assets,omitempty"`
	Source   string   `json:"source,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// Coordinator holds cluster, schedule and drift state in memory.
type Coordinator struct {
	mu          sync.Mutex
	nodes       map[string]*Node
	assignments map[string]*Assignment
	schedules   map[string]*Schedule
	nodeTTL     time.Duration
	seq         int
}

// NewCoordinator returns an empty coordinator with a 90s node heartbeat TTL.
func NewCoordinator() *Coordinator {
	return &Coordinator{
		nodes: map[string]*Node{}, assignments: map[string]*Assignment{}, schedules: map[string]*Schedule{},
		nodeTTL: 90 * time.Second,
	}
}

// Default is the process-wide coordinator used by server APIs and agent tools.
var Default = NewCoordinator()

// RegisterNode adds or updates a worker node.
func (c *Coordinator) RegisterNode(n Node) error {
	n.ID = strings.TrimSpace(n.ID)
	if n.ID == "" {
		return errors.New("swarm: node id required")
	}
	if n.Capacity <= 0 {
		n.Capacity = 1
	}
	now := time.Now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	if prev, ok := c.nodes[n.ID]; ok && prev.RegisteredAt.Unix() > 0 {
		n.RegisteredAt = prev.RegisteredAt
	} else {
		n.RegisteredAt = now
	}
	n.LastHeartbeat = now
	c.nodes[n.ID] = &n
	return nil
}

// Heartbeat refreshes a node lease.
func (c *Coordinator) Heartbeat(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.nodes[id]
	if !ok {
		return fmt.Errorf("swarm: unknown node %q", id)
	}
	n.LastHeartbeat = time.Now().UTC()
	return nil
}

// Nodes returns nodes sorted by id with active count and running assignments.
type NodeStatus struct {
	Node
	Active    bool `json:"active"`
	Assigned  int  `json:"assigned"`
	FreeSlots int  `json:"free_slots"`
}

func (c *Coordinator) Nodes(now time.Time) []NodeStatus {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []NodeStatus
	for _, n := range c.nodes {
		assigned := 0
		for _, a := range c.assignments {
			if a.NodeID == n.ID && !a.Done {
				assigned++
			}
		}
		active := now.Sub(n.LastHeartbeat) <= c.nodeTTL
		out = append(out, NodeStatus{Node: *n, Active: active, Assigned: assigned, FreeSlots: maxInt(0, n.Capacity-assigned)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Assign leases taskID to a node with capacity. When nodeID is empty the
// least-loaded active node is chosen; priority is preserved in the record.
func (c *Coordinator) Assign(taskID, nodeID string, priority int, reason string) (*Assignment, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, errors.New("swarm: task_id required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().UTC()
	for _, a := range c.assignments {
		if a.TaskID == taskID && !a.Done {
			return nil, fmt.Errorf("swarm: task %s already assigned to %s", taskID, a.NodeID)
		}
	}
	var chosen *Node
	if nodeID != "" {
		n, ok := c.nodes[nodeID]
		if !ok {
			return nil, fmt.Errorf("swarm: unknown node %q", nodeID)
		}
		chosen = n
	} else {
		var best *Node
		bestAssigned := 0
		for _, n := range c.nodes {
			if now.Sub(n.LastHeartbeat) > c.nodeTTL {
				continue
			}
			assigned := 0
			for _, a := range c.assignments {
				if a.NodeID == n.ID && !a.Done {
					assigned++
				}
			}
			if assigned >= n.Capacity {
				continue
			}
			if best == nil || assigned < bestAssigned || (assigned == bestAssigned && n.ID < best.ID) {
				best, bestAssigned = n, assigned
			}
		}
		if best == nil {
			return nil, errors.New("swarm: no active node with free capacity")
		}
		chosen = best
	}
	assigned := 0
	for _, a := range c.assignments {
		if a.NodeID == chosen.ID && !a.Done {
			assigned++
		}
	}
	if assigned >= chosen.Capacity {
		return nil, fmt.Errorf("swarm: node %s at capacity %d", chosen.ID, chosen.Capacity)
	}
	c.seq++
	id := fmt.Sprintf("assign-%d-%d", now.Unix(), c.seq)
	a := &Assignment{ID: id, TaskID: taskID, NodeID: chosen.ID, Priority: priority, Reason: reason, CreatedAt: now}
	c.assignments[id] = a
	cp := *a
	return &cp, nil
}

// CompleteAssignment releases a task lease.
func (c *Coordinator) CompleteAssignment(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	a, ok := c.assignments[id]
	if !ok {
		return fmt.Errorf("swarm: unknown assignment %q", id)
	}
	a.Done = true
	return nil
}

// Assignments returns all assignments ordered by creation time (highest priority first for active ones).
func (c *Coordinator) Assignments() []Assignment {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Assignment, 0, len(c.assignments))
	for _, a := range c.assignments {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// AddSchedule registers a periodic monitoring schedule.
func (c *Coordinator) AddSchedule(s Schedule) (Schedule, error) {
	s.ID = strings.TrimSpace(s.ID)
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" {
		return s, errors.New("swarm: schedule name required")
	}
	if len(s.Targets) == 0 {
		return s, errors.New("swarm: at least one target required")
	}
	if s.IntervalSeconds < 30 {
		s.IntervalSeconds = 30
	}
	now := time.Now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.ID == "" {
		c.seq++
		s.ID = fmt.Sprintf("sched-%d", c.seq)
	}
	if s.NextRun.IsZero() {
		s.NextRun = now.Add(time.Duration(s.IntervalSeconds) * time.Second)
	}
	cp := s
	c.schedules[cp.ID] = &cp
	return s, nil
}

// Schedules lists schedules sorted by id.
func (c *Coordinator) Schedules() []Schedule {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Schedule, 0, len(c.schedules))
	for _, s := range c.schedules {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Due returns enabled schedules whose NextRun is <= now.
func (c *Coordinator) Due(now time.Time) []Schedule {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Schedule
	for _, s := range c.schedules {
		if s.Enabled && !s.NextRun.IsZero() && !s.NextRun.After(now) {
			out = append(out, *s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NextRun.Before(out[j].NextRun) })
	return out
}

// MarkRun records a schedule execution and advances NextRun.
func (c *Coordinator) MarkRun(id string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.schedules[id]
	if !ok {
		return fmt.Errorf("swarm: unknown schedule %q", id)
	}
	s.LastRun = now
	s.Runs++
	s.NextRun = now.Add(time.Duration(s.IntervalSeconds) * time.Second)
	return nil
}

// RemoveSchedule deletes a schedule.
func (c *Coordinator) RemoveSchedule(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.schedules[id]; !ok {
		return false
	}
	delete(c.schedules, id)
	return true
}

// Diff compares two endpoint fingerprint snapshots.
func Diff(previous, current []EndpointFingerprint) Drift {
	key := func(f EndpointFingerprint) string { return strings.ToUpper(f.Method) + " " + f.Path }
	pm := map[string]EndpointFingerprint{}
	for _, f := range previous {
		pm[key(f)] = f
	}
	cm := map[string]EndpointFingerprint{}
	for _, f := range current {
		cm[key(f)] = f
	}
	var d Drift
	for k, f := range cm {
		prev, ok := pm[k]
		if !ok {
			d.Added = append(d.Added, f)
			continue
		}
		var fields []string
		if prev.Status != f.Status {
			fields = append(fields, "status")
		}
		if prev.BodyHash != "" && f.BodyHash != prev.BodyHash {
			fields = append(fields, "body")
		}
		if prev.HeaderHash != "" && f.HeaderHash != prev.HeaderHash {
			fields = append(fields, "headers")
		}
		if prev.ContentType != f.ContentType {
			fields = append(fields, "content_type")
		}
		if len(fields) > 0 {
			d.Changed = append(d.Changed, DriftChange{Before: prev, After: f, Fields: fields})
		}
	}
	for k, f := range pm {
		if _, ok := cm[k]; !ok {
			d.Removed = append(d.Removed, f)
		}
	}
	sort.Slice(d.Added, func(i, j int) bool { return key(d.Added[i]) < key(d.Added[j]) })
	sort.Slice(d.Removed, func(i, j int) bool { return key(d.Removed[i]) < key(d.Removed[j]) })
	sort.Slice(d.Changed, func(i, j int) bool { return key(d.Changed[i].Before) < key(d.Changed[j].Before) })
	return d
}

// SignPayload returns the hex HMAC-SHA256 signature for a trigger body.
func SignPayload(secret string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// ParseTrigger validates an optional HMAC signature and extracts new assets
// from a generic monitoring/FOFA/recon webhook payload.
func ParseTrigger(body []byte, secret, signature string) TriggerResult {
	if strings.TrimSpace(secret) != "" {
		want := SignPayload(secret, body)
		got := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(signature)), "sha256=")
		if !hmac.Equal([]byte(got), []byte(want)) {
			return TriggerResult{Error: "invalid webhook signature"}
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return TriggerResult{Error: "invalid JSON: " + err.Error()}
	}
	res := TriggerResult{Accepted: true}
	res.Source, _ = doc["source"].(string)
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			res.Assets = append(res.Assets, s)
		}
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			if strings.HasPrefix(x, "http://") || strings.HasPrefix(x, "https://") || strings.Contains(x, ".") && !strings.Contains(x, " ") {
				add(x)
			}
		case []any:
			for _, it := range x {
				walk(it)
			}
		case map[string]any:
			for k, it := range x {
				switch strings.ToLower(k) {
				case "assets", "targets", "domains", "urls", "hosts", "endpoints", "ips", "ip", "domain", "host", "url", "asset":
					walk(it)
				default:
					switch it.(type) {
					case map[string]any, []any:
						walk(it)
					}
				}
			}
		}
	}
	walk(doc)
	sort.Strings(res.Assets)
	if len(res.Assets) == 0 {
		return TriggerResult{Error: "payload contained no assets"}
	}
	return res
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
