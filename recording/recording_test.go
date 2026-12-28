package recording

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordingSuccessRedactionAndFailureCleanup(t *testing.T) {
	dir := t.TempDir()
	res, err := Run(context.Background(), Job{
		FindingID: 1, RetestID: 2, OutDir: dir,
		Commands: []CommandSpec{{Argv: []string{"echo", "proof-token"}}, {Argv: []string{"true"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "recorded" || res.Path == "" || res.Hash == "" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !strings.Contains(res.Transcript, "proof-token") {
		t.Fatal("missing output")
	}
	// Failure discards and leaves no artifact.
	dir2 := t.TempDir()
	res2, err := Run(context.Background(), Job{
		FindingID: 3, RetestID: 4, OutDir: dir2,
		Commands: []CommandSpec{{Argv: []string{"false"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Status != "discarded" || res2.Path != "" {
		t.Fatalf("unexpected failure result: %+v", res2)
	}
	entries, _ := os.ReadDir(dir2)
	for _, e := range entries {
		if strings.Contains(e.Name(), "finding-") {
			t.Fatalf("failed recording artifact not deleted: %s", e.Name())
		}
	}
	// Replay runs in an isolated scratch directory, not the process cwd.
	dir3 := t.TempDir()
	res3, err := Run(context.Background(), Job{
		FindingID: 5, RetestID: 6, OutDir: dir3,
		Commands: []CommandSpec{{Argv: []string{"pwd"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res3.Transcript, dir3) {
		t.Fatalf("expected replay in scratch dir under out_dir, transcript=%q", res3.Transcript)
	}
	// Redaction in identity
	id := Identity([]CommandSpec{{Argv: []string{"curl", "-u", "admin:s3cret"}, Redacted: []string{"s3cret"}}})
	if strings.Contains(id, "s3cret") || !strings.Contains(id, "[redacted]") {
		t.Fatalf("redaction failed: %q", id)
	}
	// filepath cleanup baseline
	if _, err := os.Stat(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("unexpected file")
	}
}
