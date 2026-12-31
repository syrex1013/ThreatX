package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneC2BuildsKeepsNewest(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for i := 0; i < 5; i++ {
		p := filepath.Join(dir, string(rune('a'+i)))
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := now.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	pruneC2Builds(dir, 2)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("kept %d files, want 2", len(entries))
	}
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Name()] = true
	}
	if !got["d"] || !got["e"] {
		t.Fatalf("kept %v, want d and e", got)
	}
}

func TestC2BuildSafeName(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "a/b", "..\\x", "x..y", "/etc/passwd"} {
		if c2BuildSafeName(bad) {
			t.Errorf("c2BuildSafeName(%q) should be false", bad)
		}
	}
	for _, good := range []string{"txprobe", "implant-linux-amd64", "a.b"} {
		if !c2BuildSafeName(good) {
			t.Errorf("c2BuildSafeName(%q) should be true", good)
		}
	}
}

func TestFreeTCPPort(t *testing.T) {
	p, err := freeTCPPort()
	if err != nil || p <= 0 {
		t.Fatalf("freeTCPPort = %d, %v", p, err)
	}
}
