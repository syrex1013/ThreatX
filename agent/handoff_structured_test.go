package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/syrex1013/ThreatX/memory"
)

func TestStructuredWorkingMemoryHandoffCapAndContradictions(t *testing.T) {
	ts := guardTaskStore(t)
	taskID, _ := ts.TaskID()
	intentID, err := ts.AddNode("intent", map[string]any{"summary": "probe blocked.example login"}, 0, "open", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.DB().Assets().AddFailedAngle(taskID, "tester", "blocked.example", "login attempt", "403 blocked by WAF"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tx := transcript.NewStore(filepath.Join(dir, "transcripts"))
	sid := WorkerSessionID(ts.ID(), intentID)
	big := strings.Repeat("A", 3000)
	for _, content := range [][]llm.ContentBlock{
		{{Type: llm.BlockToolUse, Name: "Bash", Input: []byte(`{"command":"curl -sI https://blocked.example/login/` + big + `"}`)}},
		{{Type: llm.BlockToolUse, Name: "Bash", Input: []byte(`{"command":"curl -s https://blocked.example/api?next=verify"}`)}},
		{{Type: llm.BlockText, Text: "Next try: verify whether the WAF blocked response can be bypassed. " + big}},
	} {
		msg := llm.Message{Role: llm.RoleAssistant, Content: content}
		if err := tx.Append(tx.MainPath(sid), transcript.Record{SessionID: sid, Type: "message", Message: &msg}); err != nil {
			t.Fatal(err)
		}
	}
	resMsg := llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{
		Type: llm.BlockToolResult, Name: "Bash", Text: "HTTP/1.1 200 OK\nWAF blocked header\n\n" + big,
	}}}
	if err := tx.Append(tx.MainPath(sid), transcript.Record{SessionID: sid, Type: "message", Message: &resMsg}); err != nil {
		t.Fatal(err)
	}
	w := &Worker{tx: tx, workDir: dir}
	if err := w.CheckpointAndResetIntentSession(context.Background(), ts.DB(), ts.ID(), intentID); err != nil {
		t.Fatal(err)
	}
	mem := memory.New(ts.DB()).Scope(ts.ID())
	body, err := mem.ContentByTitle(context.Background(), "session_checkpoint", priorAttemptCheckpointTitle(intentID))
	if err != nil || body == "" {
		t.Fatalf("checkpoint missing: %v %q", err, body)
	}
	if len(body) > WorkingMemoryHandoffMaxBytes {
		t.Fatalf("handoff exceeds 2KB cap: %d bytes", len(body))
	}
	var h WorkingMemoryHandoff
	if err := json.Unmarshal([]byte(body), &h); err != nil {
		t.Fatalf("handoff is not valid JSON: %v body=%q", err, body)
	}
	for _, key := range []string{`"tested_surfaces"`, `"observed_controls"`, `"open_leads"`, `"evidence_anchors"`, `"contradictions"`} {
		if !strings.Contains(body, key) {
			t.Fatalf("handoff missing schema key %s: %q", key, body)
		}
	}
	if len(h.TestedSurfaces) == 0 {
		t.Fatalf("expected tested_surfaces: %+v", h)
	}
	if len(h.Contradictions) == 0 {
		t.Fatalf("expected contradiction against failed_angle for blocked.example: %+v", h)
	}
	if len(h.OpenLeads) == 0 {
		t.Fatalf("expected open_leads: %+v", h)
	}
	block := PriorAttemptCheckpointBlock(context.Background(), ts, intentID)
	if !strings.Contains(block, "<working_memory_handoff>") {
		t.Fatalf("prompt block missing working_memory_handoff tag: %q", block)
	}
}

func TestMarshalWorkingMemoryHandoffHardCap(t *testing.T) {
	h := WorkingMemoryHandoff{
		TestedSurfaces:   []TestedSurface{{Host: "a.example", Path: "/" + strings.Repeat("x", 500), Method: "GET", Status: 200, Tool: "Bash", Note: strings.Repeat("n", 1000)}},
		ObservedControls: []string{strings.Repeat("c", 1000)},
		OpenLeads:        []string{strings.Repeat("l", 1000)},
		EvidenceAnchors:  []EvidenceAnchor{{TrafficRef: strings.Repeat("t", 200)}},
		Contradictions:   []string{strings.Repeat("d", 1000)},
	}
	out := MarshalWorkingMemoryHandoff(h)
	if len(out) > WorkingMemoryHandoffMaxBytes {
		t.Fatalf("len=%d > cap", len(out))
	}
	var parsed WorkingMemoryHandoff
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("cap output is not valid JSON: %v", err)
	}
}
