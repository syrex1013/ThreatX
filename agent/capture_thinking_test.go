package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/syrex1013/ThreatX/db"
)

func TestCaptureThinkingFlushPreservesLosslessChunks(t *testing.T) {
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		for _, event := range []llm.StreamEvent{
			{Type: llm.SEThinkingDelta, Text: "The "},
			{Type: llm.SETextDelta, Text: "x"},
			{Type: llm.SEThinkingDelta, Text: " quick"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		} {
			if !yield(event, nil) {
				return
			}
		}
	}}

	var activities []db.Activity
	if _, _, err := captureRun(context.Background(), agentcore.Options{Provider: provider, MaxTurns: 1}, "test", func(a db.Activity) {
		activities = append(activities, a)
	}); err != nil {
		t.Fatal(err)
	}

	var thinking []db.Activity
	for _, a := range activities {
		if a.Kind == "thinking" {
			thinking = append(thinking, a)
		}
	}
	if len(thinking) != 2 {
		t.Fatalf("thinking activities=%d, want 2: %+v", len(thinking), activities)
	}
	if thinking[0].Summary != "The " || thinking[0].Detail != "The " {
		t.Fatalf("first thinking chunk=%q detail=%q, want trailing space preserved", thinking[0].Summary, thinking[0].Detail)
	}
	if thinking[1].Summary != " quick" || thinking[1].Detail != " quick" {
		t.Fatalf("second thinking chunk=%q detail=%q", thinking[1].Summary, thinking[1].Detail)
	}
	for _, a := range thinking {
		var meta map[string]any
		if err := json.Unmarshal(a.Metadata, &meta); err != nil || meta["thinking_delta"] != true {
			t.Fatalf("metadata missing thinking_delta: %s", a.Metadata)
		}
	}
}

func TestCaptureThinkingFlushPreservesWhitespaceOnlyChunk(t *testing.T) {
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		for _, event := range []llm.StreamEvent{
			{Type: llm.SEThinkingDelta, Text: " "},
			{Type: llm.SETextDelta, Text: "done"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		} {
			if !yield(event, nil) {
				return
			}
		}
	}}

	var thinking []db.Activity
	if _, _, err := captureRun(context.Background(), agentcore.Options{Provider: provider, MaxTurns: 1}, "test", func(a db.Activity) {
		if a.Kind == "thinking" {
			thinking = append(thinking, a)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if len(thinking) != 1 || thinking[0].Detail != " " || thinking[0].Summary != " " {
		t.Fatalf("whitespace-only thinking=%+v", thinking)
	}
}
