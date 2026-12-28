package apk

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestParseBadgingAndManifest(t *testing.T) {
	out := ParseBadging("package: name='com.example.app' versionCode='3' versionName='1.2'\napplication-label:'Example'\nuses-permission: name='android.permission.INTERNET'\n")
	if out["package"] != "com.example.app" {
		t.Fatalf("package: %v", out["package"])
	}
	perms := out["permissions"].([]string)
	if len(perms) != 1 || perms[0] != "android.permission.INTERNET" {
		t.Fatalf("perms: %v", perms)
	}
	info, err := AnalyzeManifest([]byte(`{"manifest":{"package":"com.x","uses-permission":[{"name":"android.permission.CAMERA"}]}}`))
	if err != nil || info.Package != "com.x" || len(info.Permissions) != 1 {
		t.Fatalf("manifest: %+v err=%v", info, err)
	}
}

func TestExtractAPIsAndMissingTool(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.java"), []byte(`String u = "https://api.example.com/v1/login";`), 0644)
	apis, err := ExtractAPIs(dir, 10)
	if err != nil || len(apis) != 1 || apis[0] != "https://api.example.com/v1/login" {
		t.Fatalf("apis=%v err=%v", apis, err)
	}
	old := os.Getenv("PATH")
	t.Setenv("PATH", t.TempDir())
	if err := Require("definitely-not-a-real-binary-xyz"); err == nil {
		t.Fatal("expected prerequisite error")
	}
	t.Setenv("PATH", old)
	if _, err := Run(context.Background(), "definitely-not-a-real-binary-xyz"); err == nil {
		t.Fatal("expected missing binary error")
	}
}
