package llm

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/llm/cursorproto"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

const (
	cursorClientVersion = "cli-2026.09.02-c22c1a3"
	cursorClientType    = "cli"
)

func normalizeCursorBaseURL(raw string) string {
	b := strings.TrimRight(strings.TrimSpace(raw), "/")
	if b == "" {
		return "https://api2.cursor.sh"
	}
	return b
}

func cursorClientHeaders(bearer string, streaming bool) map[string]string {
	h := map[string]string{
		"authorization":           "Bearer " + bearer,
		"connect-protocol-version": "1",
		"content-type":             "application/connect+proto",
		"x-cursor-client-type":      cursorClientType,
		"x-cursor-client-version":   cursorClientVersion,
		"x-ghost-mode":              "true",
	}
	if streaming {
		h["x-cursor-streaming"] = "true"
	}
	return h
}

func buildCursorRunRequest(cfg Config, req CompletionRequest) ([]byte, error) {
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = "default"
	}
	sys := joinSystem(req.System)
	userText := cursorUserTextFromMessages(req.Messages)
	if strings.TrimSpace(userText) == "" {
		return nil, fmt.Errorf("llm/cursor: no user message")
	}
	msgID := uuid.NewString()
	userMsg := &cursorproto.UserMessage{
		Text:      userText,
		MessageId: msgID,
	}
	action := &cursorproto.ConversationAction{
		Action: &cursorproto.ConversationAction_UserMessageAction{
			UserMessageAction: &cursorproto.UserMessageAction{
				UserMessage: userMsg,
			},
		},
	}
	mcpTools := cursorMcpTools(req.Tools)
	ctxTools := cursorMcpToolDefs(req.Tools)
	run := &cursorproto.AgentRunRequest{
		ConversationState: &cursorproto.ConversationStateStructure{},
		Action:            action,
		ModelDetails: &cursorproto.ModelDetails{
			ModelId:        model,
			DisplayModelId: model,
			DisplayName:    model,
		},
		RequestedModel: &cursorproto.RequestedModel{
			ModelId: model,
		},
		McpTools: mcpTools,
	}
	if sys != "" {
		run.CustomSystemPrompt = proto.String(sys)
	}
	if len(ctxTools) > 0 {
		if uma, ok := action.Action.(*cursorproto.ConversationAction_UserMessageAction); ok {
			uma.UserMessageAction.RequestContext = &cursorproto.RequestContext{Tools: ctxTools}
		}
	}
	client := &cursorproto.AgentClientMessage{
		Message: &cursorproto.AgentClientMessage_RunRequest{
			RunRequest: run,
		},
	}
	return proto.Marshal(client)
}

func cursorUserTextFromMessages(messages []Message) string {
	var b strings.Builder
	for _, m := range messages {
		role := string(m.Role)
		if role == "" {
			role = "user"
		}
		for _, blk := range m.Content {
			switch blk.Type {
			case BlockText:
				if strings.TrimSpace(blk.Text) == "" {
					continue
				}
				if b.Len() > 0 {
					b.WriteString("\n\n")
				}
				fmt.Fprintf(&b, "%s: %s", strings.ToUpper(role), blk.Text)
			case BlockToolUse:
				if b.Len() > 0 {
					b.WriteString("\n\n")
				}
				fmt.Fprintf(&b, "ASSISTANT: [tool_use %s %s]", blk.Name, string(blk.Input))
			case BlockToolResult:
				if b.Len() > 0 {
					b.WriteString("\n\n")
				}
				fmt.Fprintf(&b, "TOOL_RESULT(%s): %s", blk.ToolUseID, cursorToolResultText(blk))
			default:
				continue
			}
		}
	}
	all := strings.TrimSpace(b.String())
	if all == "" {
		return ""
	}
	// Latest user utterance as primary text when short history was folded in.
	lastUser := ""
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role != RoleUser {
			continue
		}
		for _, blk := range messages[i].Content {
			if blk.Type == BlockText && strings.TrimSpace(blk.Text) != "" {
				lastUser = blk.Text
			}
		}
		if lastUser != "" {
			break
		}
	}
	if lastUser != "" && all != lastUser {
		return all + "\n\n---\n\n" + lastUser
	}
	return all
}

func cursorToolResultText(blk ContentBlock) string {
	var parts []string
	for _, c := range blk.Content {
		if c.Type == BlockText {
			parts = append(parts, c.Text)
		}
	}
	out := strings.Join(parts, "\n")
	if blk.IsError {
		return "error: " + out
	}
	return out
}

func cursorMcpTools(tools []ToolSchema) *cursorproto.McpTools {
	if len(tools) == 0 {
		return &cursorproto.McpTools{}
	}
	out := make([]*cursorproto.McpToolDefinition, 0, len(tools))
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema)
		if schema == nil {
			schema = []byte(`{"type":"object","properties":{}}`)
		}
		out = append(out, &cursorproto.McpToolDefinition{
			Name:               t.Name,
			ToolName:           t.Name,
			ProviderIdentifier: "threatx",
			Description:        t.Description,
			InputSchema:        schema,
			InputSchemaJson:    proto.String(string(schema)),
		})
	}
	return &cursorproto.McpTools{McpTools: out}
}

func cursorMcpToolDefs(tools []ToolSchema) []*cursorproto.McpToolDefinition {
	return cursorMcpTools(tools).McpTools
}