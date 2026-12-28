package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRuleLoadingAndDeterministicNormalization(t *testing.T) {
	rules, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 57 {
		t.Fatalf("want 57 rules, got %d", len(rules))
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("q := \"SELECT * FROM u WHERE id=\" + id\n_ = exec.Command(\"sh\", \"-c\", cmd)\n"), 0644)
	f1, err := ScanLocal(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := ScanLocal(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(f1) < 2 || len(f1) != len(f2) {
		t.Fatalf("f1=%v f2=%v", f1, f2)
	}
	for i := range f1 {
		if f1[i].File != f2[i].File || f1[i].Line != f2[i].Line || f1[i].Rule != f2[i].Rule {
			t.Fatalf("non-deterministic: %+v vs %+v", f1[i], f2[i])
		}
	}
}

func TestTraceSourceSanitizerSink(t *testing.T) {
	code := "x := r.URL.Query().Get(\"id\")\nq := \"SELECT \" + x\ndb.Query(q) // sink1\nx = html.EscapeString(x)\ndb.Query(\"SELECT \" + x) // sink2\n"
	flows, err := TraceSource(code, TraceSpec{Source: `r\.URL`, Sanitizer: `EscapeString`, Sink: `db\.Query`})
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 1 {
		t.Fatalf("expected only unsanitized flow, got %v", flows)
	}
}

func TestRepoHostAllowlist(t *testing.T) {
	if _, err := PullRepo(context.Background(), "https://evil.example/x.git", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("expected host denylist error")
	}
	if _, err := PullRepo(context.Background(), "not a url", filepath.Join(t.TempDir(), "y")); err == nil {
		t.Fatal("expected malformed URL error")
	}
}
