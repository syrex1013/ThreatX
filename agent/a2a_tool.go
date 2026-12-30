package agent

import (
	"context"
	"encoding/json"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
	"strings"
	"sync"
)

// A2ASendInput is one a2a_send invocation. URL empty targets this threatx
// deployment itself (in-process); a set URL dials that A2A agent.
type A2ASendInput struct {
	URL       string
	Message   string
	ContextID string
	TaskID    string // continue an existing peer task when the peer supports it
	Wait      bool   // block until the peer task reaches a terminal state
}

// A2AArtifact is one structured data part returned by a peer task.
type A2AArtifact struct {
	Name string          `json:"name,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
}

// A2ASendResult is the peer task's outcome as reported back to the caller.
type A2ASendResult struct {
	TaskID               string        `json:"task_id"`
	ThreatXTaskID        string        `json:"threatx_task_id,omitempty"`
	ContextID            string        `json:"context_id,omitempty"`
	State                string        `json:"state"`
	Summary              string        `json:"summary,omitempty"`
	Artifacts            []A2AArtifact `json:"artifacts,omitempty"`
	IngestedCapabilities int           `json:"ingested_capabilities,omitempty"`
	IngestedFacts        int           `json:"ingested_facts,omitempty"`
}

// A2ASendHookFunc executes one A2A send. The server wires it to either the
// in-process backend (local threatx tasks) or the a2a client (external agents).
type A2ASendHookFunc func(ctx context.Context, in A2ASendInput) (A2ASendResult, error)

var (
	a2aHookMu sync.RWMutex
	a2aHook   A2ASendHookFunc
)

// SetA2ASendHook installs (or clears, with nil) the a2a_send backend.
func SetA2ASendHook(f A2ASendHookFunc) {
	a2aHookMu.Lock()
	defer a2aHookMu.Unlock()
	a2aHook = f
}

func getA2AHook() A2ASendHookFunc {
	a2aHookMu.RLock()
	defer a2aHookMu.RUnlock()
	return a2aHook
}

// a2aSendTool lets a worker delegate work to another agent over A2A: another
// threatx task (empty URL) or any external A2A agent (card/RPC URL).
func (t *ToolSet) a2aSendTool() actool.CoreTool {
	return writeTool("a2a_send",
		"Send a message to another agent over A2A (Agent2Agent) and get its task back. Empty url targets this threatx deployment itself (spawns a new threatx task for the message). Set url to an external agent's base URL or agent-card URL to delegate there. wait=true blocks until the peer task finishes and returns its summary; wait=false returns immediately with the new task id/state.",
		obj(map[string]any{
			"message":    str("the message/task text to send (required)"),
			"url":        str("optional: external A2A agent base URL or agent-card URL; empty = this threatx deployment"),
			"context_id": str("optional: conversation context id to group related tasks"),
			"task_id":    str("optional: continue an existing peer task by id"),
			"wait":       map[string]any{"type": "boolean", "description": "optional: wait until the peer task reaches a terminal state and return its result summary"},
		}, "message"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			hook := getA2AHook()
			if hook == nil {
				return actool.Errorf("a2a_send is not wired on this deployment"), nil
			}
			var a struct {
				Message   string `json:"message"`
				URL       string `json:"url"`
				ContextID string `json:"context_id"`
				TaskID    string `json:"task_id"`
				Wait      bool   `json:"wait"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message is required"), nil
			}
			res, err := hook(ctx, A2ASendInput{
				URL: a.URL, Message: a.Message, ContextID: a.ContextID, TaskID: a.TaskID, Wait: a.Wait,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			caps, facts := t.ingestA2AArtifacts(res.Artifacts)
			res.IngestedCapabilities, res.IngestedFacts = caps, facts
			raw, _ := json.Marshal(res)
			return actool.Text(string(raw)), nil
		})
}

// peerCapability is one capability claim inside a peer data artifact:
// {"capabilities":[{holder,verb,object,evidence,status}]} (or a bare array).
type peerCapability struct {
	Holder   string `json:"holder"`
	Verb     string `json:"verb"`
	Object   string `json:"object"`
	Evidence string `json:"evidence"`
	Status   string `json:"status"`
}

type peerFinding struct {
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
}

const maxA2AIngest = 50

// ingestA2AArtifacts persists structured peer output into this task's graph so
// capabilities and findings from another agent chain locally instead of dying
// as prose. Peer claims are never verified: capabilities land unverified and
// findings land as inferred a2a-sourced facts (prove_goal refuses them).
func (t *ToolSet) ingestA2AArtifacts(arts []A2AArtifact) (caps, facts int) {
	if t.ts == nil {
		return 0, 0
	}
	for _, art := range arts {
		if caps+facts >= maxA2AIngest {
			break
		}
		if len(art.Data) == 0 {
			continue
		}
		var shaped struct {
			Capabilities []peerCapability `json:"capabilities"`
			Findings     []peerFinding    `json:"findings"`
		}
		var bare []peerCapability
		if json.Unmarshal(art.Data, &shaped) == nil && (len(shaped.Capabilities) > 0 || len(shaped.Findings) > 0) {
			for _, c := range shaped.Capabilities {
				if t.ingestPeerCapability(c) {
					caps++
				}
			}
			for _, f := range shaped.Findings {
				if t.ingestPeerFinding(f, art.Data) {
					facts++
				}
			}
			continue
		}
		if json.Unmarshal(art.Data, &bare) == nil {
			for _, c := range bare {
				if t.ingestPeerCapability(c) {
					caps++
				}
			}
		}
	}
	return caps, facts
}

func (t *ToolSet) ingestPeerCapability(c peerCapability) bool {
	verb := strings.ToLower(strings.TrimSpace(c.Verb))
	if _, ok := capabilityBaseVerb(verb); !ok {
		return false
	}
	holder := strings.ToLower(strings.TrimSpace(c.Holder))
	object := strings.TrimSpace(c.Object)
	if holder == "" || object == "" {
		return false
	}
	status := strings.ToLower(strings.TrimSpace(c.Status))
	if status != "required" && status != "closed" {
		status = "held"
	}
	evidence := strings.TrimSpace(c.Evidence)
	if evidence == "" {
		evidence = "a2a peer artifact"
	}
	_, err := t.ts.AddNode(db.KindFact, map[string]any{
		"subtype":    db.FactSubtypeCapability,
		"status":     status,
		"holder":     holder,
		"verb":       verb,
		"object":     object,
		"evidence":   evidence,
		"confidence": "inferred",
		"verified":   false,
		"source":     "a2a",
	}, 0, "confirmed", "a2a", nil)
	return err == nil
}

func (t *ToolSet) ingestPeerFinding(f peerFinding, raw json.RawMessage) bool {
	summary := strings.TrimSpace(f.Summary)
	name := strings.TrimSpace(f.Name)
	if summary == "" && name == "" {
		return false
	}
	text := "A2A peer finding"
	if f.VulnClass != "" {
		text += " [" + f.VulnClass + "]"
	}
	if f.Severity != "" {
		text += " (" + f.Severity + ")"
	}
	if name != "" {
		text += ": " + name
	}
	if summary != "" {
		text += " — " + summary
	}
	_, err := t.ts.AddNode(db.KindFact, map[string]any{
		"summary":    text,
		"source":     "a2a",
		"confidence": "inferred",
		"vulnclass":  f.VulnClass,
		"detail":     string(raw),
	}, 0, "confirmed", "a2a", nil)
	return err == nil
}
