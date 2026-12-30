package server

import (
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestPersistedControlStatus(t *testing.T) {
	cases := []struct {
		action, current, want string
		ok                    bool
	}{
		{"pause", "created", "paused", true},
		{"pause", "running", "paused", true},
		{"pause", "queued", "paused", true},
		{"pause", "done", "", false},
		{"pause", "failed", "", false},
		{"pause", "timeout", "", false},
		{"resume", "paused", "running", true},
		{"resume", "created", "running", true},
		{"resume", "running", "running", true},
		{"resume", "done", "", false},
		{"resume", "failed", "", false},
		{"resume", "timeout", "", false},
		{"resume_planning", "running", "", false},
		{"nope", "running", "", false},
	}
	for _, tc := range cases {
		got, ok := persistedControlStatus(tc.action, tc.current)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("%s/%s: got (%q,%v), want (%q,%v)", tc.action, tc.current, got, ok, tc.want, tc.ok)
		}
	}
}

// Retry revives only failed/timed-out tasks. A failed task has no goals (goal
// decomposition is the only writer of "failed"), so it re-enters bootstrap
// decomposition; a timed-out task resumes its graph on a fresh clock.
func TestRetryRevivesFailedAndTimedOutTasks(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 4); err != nil {
		t.Fatal(err)
	}

	// No runnable LLM: admission parks every retry in FIFO, so the assertion can
	// inspect the persisted revival state without live planner/worker goroutines.
	s := newAdmissionTestServer(m, func(*Task) bool { return false })

	running, err := m.CreateTask("retry running", "must be refused", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(running.ID, DeleteTaskOptions{}) }()
	if err := m.SetTaskStatus(running.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyTaskControl(running, "retry"); err == nil || !strings.Contains(err.Error(), "only a failed or timed out task") {
		t.Fatalf("retry of a running task = %v, want refusal", err)
	}

	failed, err := m.CreateTask("retry failed", "re-decompose", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(failed.ID, DeleteTaskOptions{}) }()
	if err := m.SetTaskStatus(failed.ID, "failed"); err != nil {
		t.Fatal(err)
	}
	result, err := s.applyTaskControl(failed, "retry")
	if err != nil {
		t.Fatal(err)
	}
	state := failed.lifecycleSnapshot()
	if !result.Queued || result.Status != "queued" || state.Status != "running" || state.QueueMode != "bootstrap" {
		t.Fatalf("failed task retry: result=%+v state=%+v, want queued bootstrap admission", result, state)
	}

	timedOut, err := m.CreateTask("retry timeout", "continue graph", nil, 120, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(timedOut.ID, DeleteTaskOptions{}) }()
	if _, err := m.StampTaskFirstRun(timedOut.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := timedOut.Store.AddNode(db.KindGoal, map[string]any{"text": "goal"}, 0, "open", "system", nil); err != nil {
		t.Fatal(err)
	}
	oldClock := timedOut.lifecycleSnapshot()
	if oldClock.FirstRunAt == 0 || oldClock.DeadlineAt == 0 {
		t.Fatalf("test setup did not stamp the original clock: %+v", oldClock)
	}
	if err := m.SetTaskStatus(timedOut.ID, "timeout"); err != nil {
		t.Fatal(err)
	}
	result, err = s.applyTaskControl(timedOut, "retry")
	if err != nil {
		t.Fatal(err)
	}
	state = timedOut.lifecycleSnapshot()
	if !result.Queued || state.Status != "running" || state.QueueMode != "resume" ||
		state.FirstRunAt != 0 || state.DeadlineAt != 0 {
		t.Fatalf("timed-out task retry: result=%+v state=%+v, want queued resume on a fresh clock", result, state)
	}
}
