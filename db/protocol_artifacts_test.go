package db

import (
	"strings"
	"testing"
)

func TestProtocolArtifactsPersistenceAndIsolation(t *testing.T) {
	d, taskID := offensiveTestDB(t)
	as := d.Assets()

	art, err := as.CreateProtocolArtifact(taskID, 0, "wechat", "artifacts/wechat/pkg-1", map[string]any{
		"files": 12, "secrets": []any{map[string]any{"kind": "app_secret", "redacted": "abc***"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if art.ID <= 0 || art.Kind != "wechat" || art.StorageKey != "artifacts/wechat/pkg-1" {
		t.Fatalf("artifact=%+v", art)
	}
	if _, err := as.CreateProtocolArtifact(taskID, 7, "apk", "artifacts/apk/app.apk", nil); err != nil {
		t.Fatal(err)
	}

	all, err := as.ListProtocolArtifacts(taskID, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("list all=%d err=%v", len(all), err)
	}
	onlyWX, err := as.ListProtocolArtifacts(taskID, "wechat")
	if err != nil || len(onlyWX) != 1 || onlyWX[0].ID != art.ID {
		t.Fatalf("filtered=%+v err=%v", onlyWX, err)
	}
	got, err := as.GetProtocolArtifact(taskID, art.ID)
	if err != nil || got == nil || got.Metadata["files"] == nil {
		t.Fatalf("get=%+v err=%v", got, err)
	}

	// Another task cannot read or delete this task's artifact.
	other, err := d.CreateTask("artifact isolation task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(other.ID) })
	if got, err := as.GetProtocolArtifact(other.ID, art.ID); err != nil || got != nil {
		t.Fatalf("cross-task get=%+v err=%v", got, err)
	}
	if ok, err := as.DeleteProtocolArtifact(other.ID, art.ID); err != nil || ok {
		t.Fatalf("cross-task delete ok=%v err=%v", ok, err)
	}
	ok, err := as.DeleteProtocolArtifact(taskID, art.ID)
	if err != nil || !ok {
		t.Fatalf("delete ok=%v err=%v", ok, err)
	}
}

func TestProtocolArtifactsValidationAndSecretGuard(t *testing.T) {
	d, taskID := offensiveTestDB(t)
	as := d.Assets()
	if _, err := as.CreateProtocolArtifact(taskID, 0, "", "", nil); err == nil {
		t.Fatal("empty kind accepted")
	}
	if _, err := as.CreateProtocolArtifact(taskID, 0, "wechat", "", map[string]any{
		"app_secret": "plaintext-value", "api_key": "LTAI123",
	}); err == nil || !strings.Contains(err.Error(), "plaintext secret") {
		t.Fatalf("plaintext secret metadata accepted: err=%v", err)
	}
	if _, err := as.CreateProtocolArtifact(taskID, 0, "wechat", "", map[string]any{
		"app_secret": "secret:wechat-app-1", "nested": map[string]any{"token": "ref:tok-1"},
	}); err != nil {
		t.Fatalf("secret references rejected: %v", err)
	}
}
