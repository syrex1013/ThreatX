package agent

import (
	"context"
	"errors"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// failOnceThenSucceed fails the first Complete call, then returns body.
type failOnceThenSucceed struct {
	calls int
	body  string
}

func (s *failOnceThenSucceed) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (s *failOnceThenSucceed) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	s.calls++
	if s.calls == 1 {
		return llm.Message{}, "", llm.Usage{}, errors.New("context deadline exceeded")
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(s.body)}}, "end_turn", llm.Usage{}, nil
}

// A single transient timeout used to abort the whole background compaction;
// the same provider is now retried once inside the attempt loop.
func TestCompactorCompressRetriesTransientError(t *testing.T) {
	prov := &failOnceThenSucceed{body: "retried digest"}
	c := NewCompactor(prov, "test-model")
	g, b, nodes := sampleCompactionInputs()

	body, err := c.compress(context.Background(), g, b, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if body != "retried digest" || prov.calls != 2 {
		t.Fatalf("body=%q calls=%d, want retried digest after 2 calls", body, prov.calls)
	}
}
