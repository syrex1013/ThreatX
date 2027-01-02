package oob

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Canary is one unique marker planted into user-controlled input to detect
// second-order/cross-context reuse (stored XSS, blind SSRF, admin views,
// background jobs).
type Canary struct {
	Marker    string    `json:"marker"`
	TaskID    int64     `json:"task_id"`
	Context   string    `json:"context,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// CanaryHit is one observation of a previously planted marker.
type CanaryHit struct {
	Canary   Canary    `json:"canary"`
	Where    string    `json:"where,omitempty"`
	Observed time.Time `json:"observed_at"`
}

// CanaryRegistry tracks task-scoped canary markers. It is process-local and
// shared between the second_order tool and the passive proxy analyzer.
type CanaryRegistry struct {
	mu      sync.Mutex
	markers map[string]Canary
	now     func() time.Time
}

// NewCanaryRegistry returns an empty registry.
func NewCanaryRegistry() *CanaryRegistry {
	return &CanaryRegistry{markers: map[string]Canary{}, now: time.Now}
}

var defaultCanaryRegistry = NewCanaryRegistry()

// DefaultCanaryRegistry is the process-wide registry used by the tool and the
// recording proxy.
func DefaultCanaryRegistry() *CanaryRegistry { return defaultCanaryRegistry }

// Issue creates a unique marker for one task and context string.
func (r *CanaryRegistry) Issue(taskID int64, context string) (Canary, error) {
	if taskID <= 0 {
		return Canary{}, fmt.Errorf("canary: task id required")
	}
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return Canary{}, err
	}
	c := Canary{
		Marker:    "thx-" + hex.EncodeToString(buf),
		TaskID:    taskID,
		Context:   strings.TrimSpace(context),
		CreatedAt: r.now(),
	}
	r.mu.Lock()
	r.markers[c.Marker] = c
	r.mu.Unlock()
	return c, nil
}

// List returns a task's markers, newest last.
func (r *CanaryRegistry) List(taskID int64) []Canary {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Canary
	for _, c := range r.markers {
		if c.TaskID == taskID {
			out = append(out, c)
		}
	}
	return out
}

// Scan returns every known marker found in text.
func (r *CanaryRegistry) Scan(text string) []CanaryHit {
	if text == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []CanaryHit
	for marker, c := range r.markers {
		if strings.Contains(text, marker) {
			out = append(out, CanaryHit{Canary: c, Observed: r.now()})
		}
	}
	return out
}

// ClearTask drops a task's markers (used when a task is deleted/archived).
func (r *CanaryRegistry) ClearTask(taskID int64) {
	r.mu.Lock()
	for k, c := range r.markers {
		if c.TaskID == taskID {
			delete(r.markers, k)
		}
	}
	r.mu.Unlock()
}

// Lookup returns a marker's record.
func (r *CanaryRegistry) Lookup(marker string) (Canary, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.markers[marker]
	return c, ok
}
