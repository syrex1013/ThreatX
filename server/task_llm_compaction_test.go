package server

import (
	"testing"

	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/db"
)

func TestCompactionWindowUsesFirstHealthyProfileNotMinimum(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	bigID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "big", Format: "openai", BaseURL: "http://127.0.0.1:9", Model: "big", APIKey: "test",
		ContextWindowK: 1024, Priority: 100, IsDefault: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteProfile(bigID)
	smallID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "small", Format: "openai", BaseURL: "http://127.0.0.1:9", Model: "small", APIKey: "test",
		ContextWindowK: 128, Priority: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteProfile(smallID)
	rot := true
	task, err := m.CreateTaskWithOptions("compaction window", "g", db.TaskCreateOptions{
		LLMProfileIDs: []int64{bigID, smallID}, LLMRotate: &rot,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	s := &Server{m: m, provByProfile: map[int64]*provEntry{}}
	r := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "worker"}
	want := agent.Config{ContextWindowK: 1024}.CompactionWindow()
	if got := r.CompactionWindow(); got != want {
		t.Fatalf("CompactionWindow()=%d want %d (first healthy primary, not min fallback)", got, want)
	}
}
