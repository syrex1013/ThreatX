package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/jepa"
)

func namedTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name,
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
	})
}

func TestLeanWhitelistFiltersTools(t *testing.T) {
	tools := []actool.CoreTool{namedTool("Bash"), namedTool("report_finding"), namedTool("web_search"), namedTool("Read")}
	got := filterToolsByWhitelist(tools, []string{"Bash", "report_finding"})
	if len(got) != 2 {
		t.Fatalf("filtered tools = %d, want 2", len(got))
	}
	for _, tool := range got {
		if tool.Name() != "Bash" && tool.Name() != "report_finding" {
			t.Fatalf("non-whitelisted tool leaked: %s", tool.Name())
		}
	}
}

func TestLeanOutputCapEnforced(t *testing.T) {
	big := strings.Repeat("a", 500)
	out := applyToolOutputCap(big, 100)
	if len(out) > 100 {
		t.Fatalf("capped output length = %d, want <= 100", len(out))
	}
	if !strings.Contains(out, "truncated") {
		t.Fatalf("missing truncation notice: %q", out)
	}
	if got := applyToolOutputCap("short", 100); got != "short" {
		t.Fatalf("short output changed: %q", got)
	}
	// UTF-8 boundary safety.
	utf := strings.Repeat("界", 100)
	out = applyToolOutputCap(utf, 50)
	if !strings.HasPrefix(out, "界") || len(out) > 50 {
		t.Fatalf("utf8 cap broke: len=%d", len(out))
	}
}

func TestTrimLeanOverviewDropsVerboseSections(t *testing.T) {
	data := map[string]any{
		"cold_digests":        []map[string]any{{"id": 1}},
		"coverage":            map[string]any{"pct": 1},
		"recent_facts":        make([]map[string]any, 20),
		"recent_done_intents": make([]map[string]any, 10),
	}
	trimLeanOverview(data)
	if _, ok := data["cold_digests"]; ok {
		t.Fatal("cold_digests not dropped")
	}
	if _, ok := data["coverage"]; ok {
		t.Fatal("coverage not dropped")
	}
	if n := len(data["recent_facts"].([]map[string]any)); n > 6 {
		t.Fatalf("recent_facts not trimmed: %d", n)
	}
}

func TestTaskModeOptionsPersistHelpers(t *testing.T) {
	mode, opts, err := db.NormalizeTaskModeOptions("fast_ctf", db.TaskModeOptions{SkipGoalDecomposition: true})
	if err != nil {
		t.Fatal(err)
	}
	if mode != db.TaskModeFastCTF || !opts.IsFastCTF() || !opts.SkipDecomposition() {
		t.Fatalf("unexpected normalized mode: %q %+v", mode, opts)
	}
	leanMode, leanOpts, err := db.NormalizeTaskModeOptions("", db.TaskModeOptions{Lean: true})
	if err != nil {
		t.Fatal(err)
	}
	if leanMode != db.TaskModeLean || !leanOpts.IsLean() || leanOpts.LeanOutputCap() <= 0 || !leanOpts.SkipDecomposition() {
		t.Fatalf("unexpected lean mode: %q %+v", leanMode, leanOpts)
	}
	// Context propagation keeps the same mode for agent runs.
	ctx := db.WithTaskExecutionMode(context.Background(), &db.TaskExecutionMode{Mode: "fast_ctf", Options: opts})
	if got := db.TaskExecutionModeFrom(ctx); !got.Options.IsFastCTF() {
		t.Fatal("fast_ctf flag lost through context")
	}
}

type fakeAdvisor struct{ called bool }

func (f *fakeAdvisor) Predict(ctx context.Context, snap jepa.Snapshot) (*jepa.Prediction, error) {
	f.called = true
	if strings.Contains(snap.Goal, "hunter2") {
		return nil, nil
	}
	return &jepa.Prediction{ModelVersion: "fake-v1", Hints: []jepa.Hint{{Kind: "next", Text: "try the API route", Confidence: 0.4}}}, nil
}

func TestJEPAHintIsAdvisoryUntrusted(t *testing.T) {
	advisor := &fakeAdvisor{}
	ctx := WithJEPAAdvisor(context.Background(), advisor)
	block := jepaHintBlock(ctx, 1, nil, nil, "planner", "")
	if !advisor.called {
		t.Fatal("advisor not called")
	}
	if !strings.Contains(block, "advisory") || !strings.Contains(block, "untrusted") {
		t.Fatalf("hint block missing advisory framing: %q", block)
	}
	if !strings.Contains(block, "fake-v1") || !strings.Contains(block, "try the API route") {
		t.Fatalf("hint block missing version/hint: %q", block)
	}
	if got := jepaHintBlock(context.Background(), 1, nil, nil, "planner", ""); got != "" {
		t.Fatalf("disabled JEPA should render nothing, got %q", got)
	}
}
