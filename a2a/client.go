package a2a

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client talks to one A2A agent over JSON-RPC 2.0 (HTTP; SSE for streaming).
type Client struct {
	RPCURL  string
	Token   string
	Version string // "1.0" (default) or "0.3"
	HTTP    *http.Client
	Card    *AgentCard
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) version() string {
	if c.Version == Version03 {
		return Version03
	}
	return Version1
}

// Discover fetches the agent card at {base}/.well-known/agent-card.json and
// returns a client bound to the preferred JSONRPC interface. When base already
// looks like an RPC endpoint (or the card fetch fails), it falls back to using
// base as the RPC URL with the version given in fallbackVersion.
func Discover(ctx context.Context, base, token, fallbackVersion string) (*Client, error) {
	return DiscoverWithClient(ctx, base, token, fallbackVersion, http.DefaultClient)
}

// DiscoverWithClient is Discover over a caller-supplied HTTP client, so the
// caller can apply its own dial policy to the card fetch as well as to the RPC
// calls. A nil client falls back to http.DefaultClient.
func DiscoverWithClient(ctx context.Context, base, token, fallbackVersion string, hc *http.Client) (*Client, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	base = strings.TrimSuffix(base, "/")
	cardURL := base + "/.well-known/agent-card.json"
	if strings.HasSuffix(base, "/.well-known/agent-card.json") {
		cardURL = base
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, cardURL, nil)
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err == nil && resp.StatusCode == http.StatusOK {
		var card AgentCard
		if jerr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&card); jerr == nil {
			resp.Body.Close()
			c := &Client{Token: token, Card: &card, HTTP: hc}
			pick := ""
			for _, iface := range card.SupportedInterfaces {
				if iface.ProtocolBinding != "JSONRPC" {
					continue
				}
				if pick == "" {
					pick = iface.URL
				}
				if iface.ProtocolVersion == Version1 {
					pick = iface.URL
					c.Version = Version1
					break
				}
				if iface.ProtocolVersion == Version03 && c.Version == "" {
					c.Version = Version03
				}
			}
			if pick != "" {
				c.RPCURL = pick
				if c.Version == "" {
					c.Version = Version1
				}
				return c, nil
			}
		}
	}
	if resp != nil {
		resp.Body.Close()
	}
	c := &Client{RPCURL: base, Token: token, HTTP: hc}
	if fallbackVersion == Version03 {
		c.Version = Version03
	} else {
		c.Version = Version1
	}
	return c, nil
}

func (c *Client) method(v1, v03 string) string {
	if c.version() == Version03 {
		return v03
	}
	return v1
}

func (c *Client) doRPC(ctx context.Context, method string, params any, stream bool) (*http.Response, error) {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.RPCURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("A2A-Version", c.version())
	if stream {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	return c.httpClient().Do(req)
}

func decodeRPCResult(resp *http.Response) (json.RawMessage, error) {
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("a2a http %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var env rpcResponse
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("a2a: bad response: %w", err)
	}
	if env.Error != nil {
		return nil, &Error{Code: env.Error.Code, Message: env.Error.Message}
	}
	return env.Result, nil
}

func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	resp, err := c.doRPC(ctx, method, params, false)
	if err != nil {
		return nil, err
	}
	return decodeRPCResult(resp)
}

// --- task parsing (accepts v1.0 wrapped and 0.3 flat forms) ---

type wireTask struct {
	ID        string     `json:"id"`
	ContextID string     `json:"contextId"`
	Status    wireStatus `json:"status"`
	Artifacts []Artifact `json:"artifacts"`
	History   []Message  `json:"history"`
}

type wireStatus struct {
	State     string   `json:"state"`
	Message   *Message `json:"message"`
	Timestamp string   `json:"timestamp"`
}

func (wt wireTask) normalize() *Task {
	t := &Task{
		ID:        wt.ID,
		ContextID: wt.ContextID,
		Status:    TaskStatus{State: NormalizeState(wt.Status.State), Timestamp: wt.Status.Timestamp},
		Artifacts: wt.Artifacts,
	}
	if wt.Status.Message != nil {
		m := *wt.Status.Message
		m.Role = NormalizeRole(m.Role)
		t.Status.Message = &m
	}
	for _, m := range wt.History {
		m.Role = NormalizeRole(m.Role)
		t.History = append(t.History, m)
	}
	return t
}

// parseTaskResult unwraps {"task": {...}} (v1.0) or a flat task object (0.3).
func parseTaskResult(raw json.RawMessage) (*Task, error) {
	var wrapped struct {
		Task *wireTask `json:"task"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Task != nil {
		return wrapped.Task.normalize(), nil
	}
	var flat wireTask
	if err := json.Unmarshal(raw, &flat); err != nil {
		return nil, err
	}
	return flat.normalize(), nil
}

// --- operations ---

// Send delivers a message and returns the resulting task (or agent message).
func (c *Client) Send(ctx context.Context, msg Message) (*Task, error) {
	params := map[string]any{"message": RenderMessage(msg, c.version())}
	raw, err := c.call(ctx, c.method("SendMessage", "message/send"), params)
	if err != nil {
		return nil, err
	}
	return parseTaskResult(raw)
}

// Get fetches a task by id.
func (c *Client) Get(ctx context.Context, id string) (*Task, error) {
	raw, err := c.call(ctx, c.method("GetTask", "tasks/get"), map[string]any{"id": id})
	if err != nil {
		return nil, err
	}
	return parseTaskResult(raw)
}

// Cancel requests cancellation of a task.
func (c *Client) Cancel(ctx context.Context, id string) (*Task, error) {
	raw, err := c.call(ctx, c.method("CancelTask", "tasks/cancel"), map[string]any{"id": id})
	if err != nil {
		return nil, err
	}
	return parseTaskResult(raw)
}

// List returns recent tasks, optionally within one context.
func (c *Client) List(ctx context.Context, contextID string) ([]*Task, error) {
	params := map[string]any{}
	if contextID != "" {
		params["contextId"] = contextID
	}
	raw, err := c.call(ctx, c.method("ListTasks", "tasks/list"), params)
	if err != nil {
		return nil, err
	}
	var wrapped struct {
		Tasks []wireTask `json:"tasks"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Tasks != nil {
		out := make([]*Task, 0, len(wrapped.Tasks))
		for _, wt := range wrapped.Tasks {
			out = append(out, wt.normalize())
		}
		return out, nil
	}
	return nil, fmt.Errorf("a2a: unexpected list response")
}

// StreamEvent is one normalized streaming update.
type StreamEvent struct {
	Kind     string // task | status | artifact | message
	Task     *Task
	State    string // canonical, status events
	Text     string // latest status/artifact text
	Artifact *Artifact
	Final    bool
}

// SendStreaming sends a message and streams task updates until terminal.
func (c *Client) SendStreaming(ctx context.Context, msg Message, onEvent func(StreamEvent) error) error {
	params := map[string]any{"message": RenderMessage(msg, c.version())}
	return c.stream(ctx, c.method("SendStreamingMessage", "message/stream"), params, onEvent)
}

// Subscribe resubscribes to an existing task's update stream.
func (c *Client) Subscribe(ctx context.Context, id string, onEvent func(StreamEvent) error) error {
	return c.stream(ctx, c.method("SubscribeToTask", "tasks/resubscribe"), map[string]any{"id": id}, onEvent)
}

func (c *Client) stream(ctx context.Context, method string, params any, onEvent func(StreamEvent) error) error {
	resp, err := c.doRPC(ctx, method, params, true)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return fmt.Errorf("a2a stream http %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	var data strings.Builder
	flush := func() error {
		if data.Len() == 0 {
			return nil
		}
		payload := data.String()
		data.Reset()
		ev, err := parseStreamPayload([]byte(payload))
		if err != nil {
			return err
		}
		if ev == nil {
			return nil
		}
		return onEvent(*ev)
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			data.WriteString(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return flush()
}

func parseStreamPayload(raw []byte) (*StreamEvent, error) {
	var env rpcResponse
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("a2a stream: bad event: %w", err)
	}
	if env.Error != nil {
		return nil, &Error{Code: env.Error.Code, Message: env.Error.Message}
	}
	res := env.Result
	// v1.0 wrapper keys.
	var wrapped struct {
		Task           *wireTask           `json:"task"`
		Message        *Message            `json:"message"`
		StatusUpdate   *wireStatusUpdate   `json:"statusUpdate"`
		ArtifactUpdate *wireArtifactUpdate `json:"artifactUpdate"`
	}
	if json.Unmarshal(res, &wrapped) == nil {
		switch {
		case wrapped.Task != nil:
			t := wrapped.Task.normalize()
			return &StreamEvent{Kind: "task", Task: t, State: t.Status.State, Final: IsTerminalState(t.Status.State)}, nil
		case wrapped.StatusUpdate != nil:
			su := wrapped.StatusUpdate
			ev := &StreamEvent{Kind: "status", State: NormalizeState(su.Status.State)}
			if su.Status.Message != nil {
				ev.Text = MessageText(su.Status.Message.Parts)
			}
			ev.Final = IsTerminalState(ev.State)
			return ev, nil
		case wrapped.ArtifactUpdate != nil:
			au := wrapped.ArtifactUpdate
			return &StreamEvent{Kind: "artifact", Artifact: &au.Artifact, Text: MessageText(au.Artifact.Part), Final: au.LastChunk != nil && *au.LastChunk}, nil
		case wrapped.Message != nil:
			m := *wrapped.Message
			m.Role = NormalizeRole(m.Role)
			return &StreamEvent{Kind: "message", Text: MessageText(m.Parts), Final: true}, nil
		}
	}
	// 0.3 flat forms carry a kind discriminator.
	var flat struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal(res, &flat)
	switch flat.Kind {
	case "task":
		var wt wireTask
		if err := json.Unmarshal(res, &wt); err != nil {
			return nil, err
		}
		t := wt.normalize()
		return &StreamEvent{Kind: "task", Task: t, State: t.Status.State, Final: IsTerminalState(t.Status.State)}, nil
	case "status-update":
		var su wireStatusUpdate
		if err := json.Unmarshal(res, &su); err != nil {
			return nil, err
		}
		ev := &StreamEvent{Kind: "status", State: NormalizeState(su.Status.State), Final: su.Final}
		if su.Status.Message != nil {
			ev.Text = MessageText(su.Status.Message.Parts)
		}
		return ev, nil
	case "artifact-update":
		var au wireArtifactUpdate
		if err := json.Unmarshal(res, &au); err != nil {
			return nil, err
		}
		return &StreamEvent{Kind: "artifact", Artifact: &au.Artifact, Text: MessageText(au.Artifact.Part), Final: au.LastChunk != nil && *au.LastChunk}, nil
	case "message":
		var m Message
		if err := json.Unmarshal(res, &m); err != nil {
			return nil, err
		}
		m.Role = NormalizeRole(m.Role)
		return &StreamEvent{Kind: "message", Text: MessageText(m.Parts), Final: true}, nil
	}
	return nil, nil
}

type wireStatusUpdate struct {
	TaskID    string     `json:"taskId"`
	ContextID string     `json:"contextId"`
	Status    wireStatus `json:"status"`
	Final     bool       `json:"final"`
}

type wireArtifactUpdate struct {
	TaskID    string   `json:"taskId"`
	Artifact  Artifact `json:"artifact"`
	Append    bool     `json:"append"`
	LastChunk *bool    `json:"lastChunk"`
}

// WaitForTerminal polls Get until the task reaches a terminal state or ctx ends.
func (c *Client) WaitForTerminal(ctx context.Context, id string, interval time.Duration) (*Task, error) {
	if interval <= 0 {
		interval = time.Second
	}
	for {
		t, err := c.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		if t != nil && IsTerminalState(t.Status.State) {
			return t, nil
		}
		select {
		case <-ctx.Done():
			return t, ctx.Err()
		case <-time.After(interval):
		}
	}
}
