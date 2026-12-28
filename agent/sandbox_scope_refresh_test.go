package agent

import (
	"context"
	"testing"
)

func TestSandboxRunInfoRefreshesScopeLive(t *testing.T) {
	calls := 0
	info := SandboxRunInfo{
		TaskID: "42",
		RefreshScope: func() ([]string, []string, error) {
			calls++
			if calls == 1 {
				return []string{"old.example"}, []string{"10.0.0.0/8"}, nil
			}
			return []string{"new.example", "root.example"}, []string{"192.168.0.0/16"}, nil
		},
	}
	ctx := WithSandboxRunInfo(context.Background(), info)
	got, ok := SandboxRunInfoFromContext(ctx)
	if !ok || len(got.ScopeDomains) != 1 || got.ScopeDomains[0] != "old.example" {
		t.Fatalf("first read = %+v ok=%v", got, ok)
	}
	got, ok = SandboxRunInfoFromContext(ctx)
	if !ok || len(got.ScopeDomains) != 2 || got.ScopeDomains[0] != "new.example" || len(got.ScopeCIDRs) != 1 || got.ScopeCIDRs[0] != "192.168.0.0/16" {
		t.Fatalf("refreshed read = %+v ok=%v", got, ok)
	}
	if calls != 2 {
		t.Fatalf("refresh calls = %d, want 2", calls)
	}
	// nil/error refresh keeps the embedded scope instead of clearing it.
	info2 := SandboxRunInfo{TaskID: "1", ScopeDomains: []string{"keep.example"}, RefreshScope: func() ([]string, []string, error) {
		return nil, nil, context.DeadlineExceeded
	}}
	ctx2 := WithSandboxRunInfo(context.Background(), info2)
	got2, ok := SandboxRunInfoFromContext(ctx2)
	if !ok || len(got2.ScopeDomains) != 1 || got2.ScopeDomains[0] != "keep.example" {
		t.Fatalf("error refresh should keep old scope: %+v", got2)
	}
}
