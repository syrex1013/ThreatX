// Package a2a implements the client side of Google's Agent2Agent protocol
// (v1.0 primary, 0.3 wire-compatible parsing). The server side lives in
// server/a2a.go; both share the normalized shapes defined here.
package a2a

import (
	"encoding/json"
	"strings"
)

// Canonical internal task states (0.3 kebab spellings). Renderers map them to
// the v1.0 TASK_STATE_* ProtoJSON names per request version.
const (
	StateSubmitted     = "submitted"
	StateWorking       = "working"
	StateInputRequired = "input-required"
	StateCompleted     = "completed"
	StateFailed        = "failed"
	StateCanceled      = "canceled"
	StateRejected      = "rejected"
	StateAuthRequired  = "auth-required"
)

// IsTerminalState reports whether a canonical state ends a task.
func IsTerminalState(s string) bool {
	switch s {
	case StateCompleted, StateFailed, StateCanceled, StateRejected:
		return true
	}
	return false
}

// NormalizeState folds a wire state (v1.0 TASK_STATE_* or 0.3 kebab) into the
// canonical kebab spelling.
func NormalizeState(s string) string {
	s = strings.TrimPrefix(s, "TASK_STATE_")
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "_", "-")
	switch s {
	case "unspecified":
		return StateSubmitted
	case "cancelled":
		return StateCanceled
	}
	return s
}

// StateForVersion renders a canonical state for a protocol version.
func StateForVersion(canonical, version string) string {
	if version == Version1 {
		switch canonical {
		case StateSubmitted:
			return "TASK_STATE_SUBMITTED"
		case StateWorking:
			return "TASK_STATE_WORKING"
		case StateInputRequired:
			return "TASK_STATE_INPUT_REQUIRED"
		case StateAuthRequired:
			return "TASK_STATE_AUTH_REQUIRED"
		case StateCompleted:
			return "TASK_STATE_COMPLETED"
		case StateFailed:
			return "TASK_STATE_FAILED"
		case StateCanceled:
			return "TASK_STATE_CANCELED"
		case StateRejected:
			return "TASK_STATE_REJECTED"
		}
		return "TASK_STATE_UNSPECIFIED"
	}
	return canonical
}

// Protocol versions understood on the wire.
const (
	Version1  = "1.0"
	Version03 = "0.3"
)

// Part is one message/artifact content piece. Exactly one of Text/Data/URL/Raw
// is set. Wire v1.0 uses member names; 0.3 adds a kind discriminator — parsing
// accepts both, rendering follows the request version.
type Part struct {
	Text      string          `json:"text,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	URL       string          `json:"url,omitempty"`
	Raw       string          `json:"raw,omitempty"`
	MediaType string          `json:"mediaType,omitempty"`
	Filename  string          `json:"filename,omitempty"`
}

// UnmarshalJSON accepts v1.0 member parts and 0.3 kind-tagged parts.
func (p *Part) UnmarshalJSON(raw []byte) error {
	var probe struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal(raw, &probe)
	type plain Part
	var v plain
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	*p = Part(v)
	return nil
}

// MessageText joins the text of every text part.
func MessageText(parts []Part) string {
	var b strings.Builder
	for _, p := range parts {
		if p.Text == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(p.Text)
	}
	return b.String()
}

// Message is an A2A message (role user|agent in canonical lowercase form).
type Message struct {
	ID        string `json:"messageId"`
	Role      string `json:"role"`
	Parts     []Part `json:"parts"`
	ContextID string `json:"contextId,omitempty"`
	TaskID    string `json:"taskId,omitempty"`
}

// NormalizeRole folds ROLE_USER/ROLE_AGENT and lowercase spellings together.
func NormalizeRole(r string) string {
	switch strings.ToLower(strings.TrimPrefix(r, "ROLE_")) {
	case "agent":
		return "agent"
	default:
		return "user"
	}
}

// RoleForVersion renders the role for a protocol version.
func RoleForVersion(role, version string) string {
	if version == Version1 {
		if NormalizeRole(role) == "agent" {
			return "ROLE_AGENT"
		}
		return "ROLE_USER"
	}
	return NormalizeRole(role)
}

type Artifact struct {
	ID   string `json:"artifactId"`
	Name string `json:"name,omitempty"`
	Part []Part `json:"parts"`
}

// TaskStatus is the status block inside a Task.
type TaskStatus struct {
	State     string   `json:"state"`
	Message   *Message `json:"message,omitempty"`
	Timestamp string   `json:"timestamp,omitempty"`
}

// Task is the normalized task shape returned by client calls.
type Task struct {
	ID        string     `json:"id"`
	ContextID string     `json:"contextId,omitempty"`
	Status    TaskStatus `json:"status"`
	Artifacts []Artifact `json:"artifacts,omitempty"`
	History   []Message  `json:"history,omitempty"`
}

// TaskView is the server-side render input: a task plus display text.
type TaskView struct {
	ID        string
	ThreatXID string // underlying threatx task id (metadata only)
	ContextID string
	Prompt    string // original user text (history)
	State     string // canonical kebab state
	Summary   string // latest agent-facing text (status message / artifact)
}

// AgentSkill is one capability unit on an agent card.
type AgentSkill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Examples    []string `json:"examples,omitempty"`
}

// AgentInterface is one reachable protocol binding on an agent card.
type AgentInterface struct {
	URL             string `json:"url"`
	ProtocolBinding string `json:"protocolBinding"`
	ProtocolVersion string `json:"protocolVersion"`
	Tenant          string `json:"tenant,omitempty"`
}

// AgentCapabilities advertises optional protocol features.
type AgentCapabilities struct {
	Streaming         bool `json:"streaming"`
	PushNotifications bool `json:"pushNotifications"`
	ExtendedAgentCard bool `json:"extendedAgentCard"`
}

// AgentCard is the /.well-known/agent-card.json document (v1.0 shape).
type AgentCard struct {
	Name                string            `json:"name"`
	Description         string            `json:"description"`
	SupportedInterfaces []AgentInterface  `json:"supportedInterfaces"`
	Version             string            `json:"version"`
	Capabilities        AgentCapabilities `json:"capabilities"`
	DefaultInputModes   []string          `json:"defaultInputModes"`
	DefaultOutputModes  []string          `json:"defaultOutputModes"`
	Skills              []AgentSkill      `json:"skills"`
	DocumentationURL    string            `json:"documentationUrl,omitempty"`
	IconURL             string            `json:"iconUrl,omitempty"`
}

// RPC envelope shared by client and server.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}
type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcErrorBody   `json:"error,omitempty"`
}

// A2A-specific JSON-RPC error codes.
const (
	ErrCodeTaskNotFound        = -32001
	ErrCodeTaskNotCancelable   = -32002
	ErrCodePushNotSupported    = -32003
	ErrCodeUnsupportedOp       = -32004
	ErrCodeVersionNotSupported = -32009
)

// Error is a JSON-RPC error returned by an A2A peer.
type Error struct {
	Code    int
	Message string
}

func (e *Error) Error() string { return e.Message }

// RenderTask produces the wire Task object for a version.
func RenderTask(v TaskView, version string) map[string]any {
	status := map[string]any{
		"state": StateForVersion(v.State, version),
	}
	if v.Summary != "" {
		status["message"] = RenderMessage(Message{
			ID:    v.ID + "-status",
			Role:  "agent",
			Parts: []Part{{Text: v.Summary}},
		}, version)
	}
	task := map[string]any{
		"id":        v.ID,
		"contextId": v.ContextID,
		"status":    status,
		"metadata":  map[string]any{"threatx_task": v.ThreatXID},
	}
	if v.Prompt != "" {
		task["history"] = []any{RenderMessage(Message{
			ID: v.ID + "-user", Role: "user", Parts: []Part{{Text: v.Prompt}},
		}, version)}
	}
	if IsTerminalState(v.State) && v.Summary != "" {
		task["artifacts"] = []any{map[string]any{
			"artifactId": v.ID + "-result",
			"name":       "result",
			"parts":      []any{map[string]any{"text": v.Summary}},
		}}
	}
	if version != Version1 {
		task["kind"] = "task"
	}
	return task
}

// RenderMessage produces the wire Message object for a version.
func RenderMessage(m Message, version string) map[string]any {
	parts := make([]any, 0, len(m.Parts))
	for _, p := range m.Parts {
		pm := map[string]any{}
		if p.Text != "" {
			pm["text"] = p.Text
		}
		if len(p.Data) > 0 {
			pm["data"] = p.Data
		}
		if p.URL != "" {
			pm["url"] = p.URL
		}
		if p.Raw != "" {
			pm["raw"] = p.Raw
		}
		if p.MediaType != "" {
			pm["mediaType"] = p.MediaType
		}
		if p.Filename != "" {
			pm["filename"] = p.Filename
		}
		if version != Version1 {
			switch {
			case p.Text != "":
				pm["kind"] = "text"
			case p.URL != "":
				pm["kind"] = "file"
			case len(p.Data) > 0:
				pm["kind"] = "data"
			default:
				pm["kind"] = "text"
			}
		}
		parts = append(parts, pm)
	}
	msg := map[string]any{
		"messageId": m.ID,
		"role":      RoleForVersion(m.Role, version),
		"parts":     parts,
	}
	if m.ContextID != "" {
		msg["contextId"] = m.ContextID
	}
	if m.TaskID != "" {
		msg["taskId"] = m.TaskID
	}
	if version != Version1 {
		msg["kind"] = "message"
	}
	return msg
}
