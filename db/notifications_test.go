package db

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestOperatorQuestionPrefersMetadata(t *testing.T) {
	got := OperatorQuestion(
		`OPERATOR INPUT REQUESTED: ignored (this intent is pausing; reply here to resume it with your answer)`,
		json.RawMessage(`{"operator_prompt":{"question":"paste the apk list"}}`),
	)
	if got != "paste the apk list" {
		t.Fatalf("question = %q", got)
	}
}

func TestOperatorQuestionStripsPauseSuffix(t *testing.T) {
	got := OperatorQuestion(
		`OPERATOR INPUT REQUESTED: run the one-liner (this intent is pausing; reply here to resume it with your answer)`,
		nil,
	)
	if got != "run the one-liner" {
		t.Fatalf("question = %q", got)
	}
}

func TestListPendingOperatorInputs(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	task, err := d.CreateTask("operator notify", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		d.Close()
	})
	store := d.Exploration(task.ExplorationID)

	pendingID, err := store.AddIntent(map[string]any{"summary": "needs apk"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.ClaimIntentToken(pendingID, "work#1")
	if err != nil || token == "" {
		t.Fatalf("claim pending: token=%q err=%v", token, err)
	}
	meta, _ := json.Marshal(map[string]any{"operator_prompt": map[string]any{"question": "paste apk links"}})
	if _, err := store.AppendActivity(Activity{
		NodeID:   &pendingID,
		Worker:   "worker",
		Kind:     "user",
		Summary:  "OPERATOR INPUT REQUESTED: paste apk links (this intent is pausing; reply here to resume it with your answer)",
		Metadata: meta,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SettleIntentClaim(pendingID, token, "paused"); err != nil {
		t.Fatal(err)
	}

	pausedID, err := store.AddIntent(map[string]any{"summary": "user pause"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err = store.ClaimIntentToken(pausedID, "work#2")
	if err != nil || token == "" {
		t.Fatalf("claim paused: token=%q err=%v", token, err)
	}
	if err := store.SettleIntentClaim(pausedID, token, "paused"); err != nil {
		t.Fatal(err)
	}

	answeredID, err := store.AddIntent(map[string]any{"summary": "already answered"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err = store.ClaimIntentToken(answeredID, "work#3")
	if err != nil || token == "" {
		t.Fatalf("claim answered: token=%q err=%v", token, err)
	}
	if _, err := store.AppendActivity(Activity{
		NodeID:   &answeredID,
		Worker:   "worker",
		Kind:     "user",
		Summary:  "OPERATOR INPUT REQUESTED: old question (this intent is pausing; reply here to resume it with your answer)",
		Metadata: meta,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(Activity{
		NodeID:  &answeredID,
		Worker:  "user",
		Kind:    "user",
		Summary: "here is the output",
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SettleIntentClaim(answeredID, token, "paused"); err != nil {
		t.Fatal(err)
	}

	got, err := d.ListPendingOperatorInputs()
	if err != nil {
		t.Fatal(err)
	}
	var found *PendingOperatorInput
	for i := range got {
		if got[i].IntentID == pendingID {
			found = &got[i]
		}
		if got[i].IntentID == pausedID || got[i].IntentID == answeredID {
			t.Fatalf("unexpected pending intent %d", got[i].IntentID)
		}
	}
	if found == nil {
		t.Fatal("pending operator request missing")
	}
	if found.TaskID != task.ID || found.Question != "paste apk links" || found.Read {
		t.Fatalf("pending = %+v", found)
	}

	marked, err := d.MarkOperatorNotificationsRead([]string{
		fmt.Sprintf("operator:%d:%d", task.ID, pendingID),
	})
	if err != nil || marked != 1 {
		t.Fatalf("mark read: marked=%d err=%v", marked, err)
	}
	got, err = d.ListPendingOperatorInputs()
	if err != nil {
		t.Fatal(err)
	}
	for i := range got {
		if got[i].IntentID == pendingID && !got[i].Read {
			t.Fatalf("expected read after mark: %+v", got[i])
		}
	}
}
