package agent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/syrex1013/ThreatX/memory"
)

func TestCheckpointAndResetPersistsMemoryAndPromptBlock(t *testing.T) {
	ts := guardTaskStore(t)
	intentID, err := ts.AddNode("intent", map[string]any{"summary": "probe example.com"}, 0, "open", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tx := transcript.NewStore(filepath.Join(dir, "transcripts"))
	sid := WorkerSessionID(ts.ID(), intentID)
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
		Type: llm.BlockToolUse, Name: "Bash", Input: []byte(`{"command":"curl -sI https://example.com"}`),
	}}}
	if err := tx.Append(tx.MainPath(sid), transcript.Record{SessionID: sid, Type: "message", Message: &msg}); err != nil {
		t.Fatal(err)
	}
	w := &Worker{tx: tx, workDir: dir}
	if err := w.CheckpointAndResetIntentSession(context.Background(), ts.DB(), ts.ID(), intentID); err != nil {
		t.Fatal(err)
	}
	block := PriorAttemptCheckpointBlock(context.Background(), ts, intentID)
	for _, want := range []string{"prior_attempt_checkpoint", "Bash", "Do NOT re-run"} {
		if !strings.Contains(block, want) {
			t.Fatalf("retry prompt missing %q: %q", want, block)
		}
	}
	mem := memory.New(ts.DB()).Scope(ts.ID())
	body, err := mem.ContentByTitle(context.Background(), "session_checkpoint", priorAttemptCheckpointTitle(intentID))
	if err != nil || !strings.Contains(body, "curl -sI https://example.com") {
		t.Fatalf("memory checkpoint missing full tool input: err=%v body=%q", err, body)
	}
}
