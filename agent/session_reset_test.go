package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/transcript"
)

func TestResetAgentSessionRemovesTranscriptAndNoaState(t *testing.T) {
	dir := t.TempDir()
	tx := transcript.NewStore(filepath.Join(dir, "transcripts"))
	sid := WorkerSessionID(7, 42)
	if err := tx.Append(tx.MainPath(sid), transcript.Record{SessionID: sid, Type: "boundary"}); err != nil {
		t.Fatal(err)
	}
	noaDir := filepath.Join(dir, "noa", sid)
	if err := os.MkdirAll(noaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(noaDir, "state.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A sibling session must survive the reset.
	other := WorkerSessionID(7, 43)
	if err := tx.Append(tx.MainPath(other), transcript.Record{SessionID: other, Type: "boundary"}); err != nil {
		t.Fatal(err)
	}

	if err := ResetAgentSession(tx, dir, sid); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tx.MainPath(sid)); !os.IsNotExist(err) {
		t.Fatalf("transcript still present: %v", err)
	}
	if _, err := os.Stat(noaDir); !os.IsNotExist(err) {
		t.Fatalf("noa state still present: %v", err)
	}
	if _, err := os.Stat(tx.MainPath(other)); err != nil {
		t.Fatalf("sibling transcript removed: %v", err)
	}
}
