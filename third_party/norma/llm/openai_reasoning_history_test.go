package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

// GLM/Zhipu-style endpoints reject echoed reasoning_content with 400
// ("thinking content is not allowed in chat history for non-reasoning
// models") when the request is not in thinking mode. DeepSeek-style
// thinking mode, in contrast, requires the echo. The echo must therefore
// follow the request's thinking flag, not the mere presence of thinking
// blocks in history.
func TestBuildBodyReasoningContentFollowsThinkingMode(t *testing.T) {
	req := CompletionRequest{
		Messages: []Message{{
			Role: RoleAssistant,
			Content: []ContentBlock{
				{Type: BlockThinking, Thinking: "why I did that"},
				{Type: BlockText, Text: "done"},
			},
		}},
	}
	p := &openaiProvider{cfg: Config{Format: FormatOpenAI, Model: "m", APIKey: "k", BaseURL: "https://x/v1"}}

	// Non-thinking request: no reasoning_content may go out.
	body, err := p.buildBody(req, false)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Messages []struct {
			ReasoningContent string `json:"reasoning_content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	for _, m := range got.Messages {
		if m.ReasoningContent != "" {
			t.Fatalf("reasoning_content leaked in non-thinking request: %q", m.ReasoningContent)
		}
	}

	// Thinking request: the echo is required (DeepSeek-style thinking mode).
	req.Thinking = "enabled"
	body, err = p.buildBody(req, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Messages) == 0 || !strings.Contains(got.Messages[0].ReasoningContent, "why I did that") {
		t.Fatalf("thinking request lost reasoning_content echo: %+v", got)
	}
}
