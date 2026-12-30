package agent

import (
	"context"
	"errors"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type stubComplete struct {
	calls int
	err   error
	body  string
	hang  bool
}

func (s *stubComplete) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (s *stubComplete) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	s.calls++
	if s.hang {
		<-ctx.Done()
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
	if s.err != nil {
		return llm.Message{}, "", llm.Usage{}, s.err
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(s.body)}}, "end_turn", llm.Usage{}, nil
}

func TestCompactorFallsBackAfterPrimaryTimeout(t *testing.T) {
	primary := &stubComplete{hang: true}
	fallback := &stubComplete{body: "fallback digest"}
	c := NewCompactor(primary, "test-model")
	c.callTimeout = 20 * time.Millisecond
	c.SetFallbackProvider(fallback)
	g, b, nodes := sampleCompactionInputs()

	body, err := c.compress(context.Background(), g, b, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if body != "fallback digest" {
		t.Fatalf("body = %q, want fallback digest", body)
	}
	if primary.calls == 0 || fallback.calls != 1 {
		t.Fatalf("calls primary=%d fallback=%d, want primary timeout then one fallback", primary.calls, fallback.calls)
	}
}

func TestCompactorFallsBackAfterPrimaryError(t *testing.T) {
	primary := &stubComplete{err: errors.New("429 rate limit")}
	fallback := &stubComplete{body: "recovered"}
	c := NewCompactor(primary, "test-model")
	c.SetFallbackProvider(fallback)
	g, b, nodes := sampleCompactionInputs()

	body, err := c.compress(context.Background(), g, b, nodes)
	if err != nil || body != "recovered" {
		t.Fatalf("body=%q err=%v, want recovered", body, err)
	}
}
