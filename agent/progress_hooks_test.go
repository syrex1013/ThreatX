package agent

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func toolTurn(name string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockToolUse, ID: "t-" + name, Name: name, Input: json.RawMessage(`{}`)},
	}}
}

func textTurn(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}
}

func TestNudgeWriteBackOnceAfterProbes(t *testing.T) {
	fired := &atomic.Bool{}
	msgs := []llm.Message{toolTurn("dir_probe"), textTurn("nothing found")}
	got := NudgeWriteBack(context.Background(), msgs, fired, "test")
	if len(got) != 1 || got[0] != WriteBackNudge {
		t.Fatalf("first nudge = %v", got)
	}
	if got := NudgeWriteBack(context.Background(), msgs, fired, "test"); got != nil {
		t.Fatalf("second nudge = %v", got)
	}
}

func TestNudgeWriteBackSkipsPersistAskAndRefusal(t *testing.T) {
	if got := NudgeWriteBack(context.Background(), []llm.Message{toolTurn("dir_probe"), toolTurn("record_fact"), textTurn("done")}, &atomic.Bool{}, "test"); got != nil {
		t.Fatalf("persist should skip: %v", got)
	}
	if got := NudgeWriteBack(context.Background(), []llm.Message{toolTurn("ssrf_probe"), toolTurn("ask_operator"), textTurn("waiting")}, &atomic.Bool{}, "test"); got != nil {
		t.Fatalf("ask_operator should skip: %v", got)
	}
	tr := &stopTracker{}
	tr.set("refusal")
	ctx := context.WithValue(context.Background(), stopTrackerKey{}, tr)
	if got := NudgeWriteBack(ctx, []llm.Message{toolTurn("nuclei_scan"), textTurn("I cannot help")}, &atomic.Bool{}, "test"); got != nil {
		t.Fatalf("refusal should skip: %v", got)
	}
	if got := NudgeWriteBack(context.Background(), []llm.Message{assistantThinking("plan")}, &atomic.Bool{}, "test"); got != nil {
		t.Fatalf("thinking-only should skip: %v", got)
	}
}

func TestWrapWriteBackHooksForwardPromptLifecycle(t *testing.T) {
	inner := &promptCaptureHooks{}
	h := WrapWriteBackHooks(inner, "test")
	firer, ok := h.(interface {
		FireSessionStart(context.Context)
		FireUserPromptSubmit(context.Context, string) string
	})
	if !ok {
		t.Fatal("write-back wrapper must keep session and prompt hooks")
	}
	firer.FireSessionStart(context.Background())
	if inner.started != 1 {
		t.Fatalf("session start forwards = %d, want 1", inner.started)
	}
	if got := firer.FireUserPromptSubmit(context.Background(), "go"); got != "injected" || inner.prompt != "go" {
		t.Fatalf("prompt submit = %q prompt=%q", got, inner.prompt)
	}
}
