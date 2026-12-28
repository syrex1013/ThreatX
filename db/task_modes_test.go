package db

import (
	"context"
	"reflect"
	"testing"
)

func TestTaskModeOptionsPersistedAtCreation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTaskWithOptions("ctf fast", "capture the flag", TaskCreateOptions{
		TaskMode: TaskModeFastCTF,
		TaskModeOptions: TaskModeOptions{
			SkipGoalDecomposition:    true,
			SeedGoals:                []string{"capture flag 1", "capture flag 2"},
			EscalationProfileIDs:     []int64{11, 12},
			StallEscalationThreshold: 2,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	rec, err := d.GetTaskExecutionMode(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec == nil {
		t.Fatal("expected persisted task execution mode")
	}
	if rec.Mode != TaskModeFastCTF || !rec.Options.IsFastCTF() || !rec.Options.SkipDecomposition() {
		t.Fatalf("mode flags not persisted: %+v", rec)
	}
	if !reflect.DeepEqual(rec.Options.SeedGoals, []string{"capture flag 1", "capture flag 2"}) {
		t.Fatalf("seed goals not persisted: %+v", rec.Options.SeedGoals)
	}
	if !reflect.DeepEqual(rec.Options.EscalationProfileIDs, []int64{11, 12}) || rec.Options.EffectiveStallThreshold() != 2 {
		t.Fatalf("escalation options not persisted: %+v", rec.Options)
	}

	// Default task creation has no mode row (default behavior unchanged).
	plain, err := d.CreateTaskWithOptions("plain", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(plain.ID) })
	if rec, err := d.GetTaskExecutionMode(plain.ID); err != nil || rec != nil {
		t.Fatalf("plain task mode = %+v, err=%v, want nil", rec, err)
	}
}

func TestLeanModeOptionsRoundTripAndValidation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTaskWithOptions("lean task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	rec, err := d.SaveTaskExecutionMode(task.ID, TaskModeLean, TaskModeOptions{
		LeanToolWhitelist:   []string{"Bash", "report_finding"},
		LeanToolOutputBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Mode != TaskModeLean || !rec.Options.IsLean() || rec.Options.LeanOutputCap() != 4096 {
		t.Fatalf("lean mode not normalized/persisted: %+v", rec)
	}
	got, err := d.GetTaskExecutionMode(task.ID)
	if err != nil || got == nil {
		t.Fatalf("get: %+v err=%v", got, err)
	}
	if !reflect.DeepEqual(got.Options.EffectiveWhitelist(), []string{"Bash", "report_finding"}) {
		t.Fatalf("whitelist = %v", got.Options.EffectiveWhitelist())
	}

	if _, _, err := NormalizeTaskModeOptions("bogus", TaskModeOptions{}); err == nil {
		t.Fatal("invalid mode accepted")
	}
	if _, _, err := NormalizeTaskModeOptions(TaskModeFastCTF, TaskModeOptions{LeanToolOutputBytes: -1}); err == nil {
		t.Fatal("negative output cap accepted")
	}
	if _, _, err := NormalizeTaskModeOptions(TaskModeFastCTF, TaskModeOptions{EscalationProfileIDs: []int64{1, 1}}); err == nil {
		t.Fatal("duplicate escalation profile accepted")
	}

	// Context helper carries mode options to agent runs.
	ctx := WithTaskExecutionMode(context.Background(), got)
	if from := TaskExecutionModeFrom(ctx); !from.Options.IsLean() || from.Options.LeanOutputCap() != 4096 {
		t.Fatalf("context mode lost: %+v", from)
	}
}
