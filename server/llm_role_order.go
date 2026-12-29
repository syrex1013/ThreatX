package server

import (
	"context"
	"iter"

	"github.com/Autumn-27/norma/llm"
)

// roleOrderProvider normalizes message role ordering before delegating to the
// underlying provider. Some OpenAI-compatible gateways reject consecutive
// same-role messages or orphaned tool results with HTTP 400 ("the message roles
// or their ordering ..."). Normalizing at the provider boundary protects every
// agent path (worker, planner, chat, compaction).
type roleOrderProvider struct {
	inner llm.Provider
}

func wrapRoleOrder(p llm.Provider) llm.Provider {
	if p == nil {
		return nil
	}
	return &roleOrderProvider{inner: p}
}

func (p *roleOrderProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	req.Messages = normalizeMessageRoles(req.Messages)
	return p.inner.Stream(ctx, req)
}

func (p *roleOrderProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	req.Messages = normalizeMessageRoles(req.Messages)
	return p.inner.Complete(ctx, req)
}

// normalizeMessageRoles merges consecutive same-role messages and drops
// orphaned tool_use/tool_result blocks. The returned slice is fresh; input
// content blocks are never mutated.
func normalizeMessageRoles(msgs []llm.Message) []llm.Message {
	merged := make([]llm.Message, 0, len(msgs))
	for _, m := range msgs {
		if n := len(merged); n > 0 && merged[n-1].Role == m.Role {
			merged[n-1].Content = append(append([]llm.ContentBlock{}, merged[n-1].Content...), m.Content...)
			continue
		}
		merged = append(merged, llm.Message{Role: m.Role, Content: append([]llm.ContentBlock{}, m.Content...)})
	}
	return llm.PairToolBlocks(merged)
}
