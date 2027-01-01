package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestAddIntentRejectsDuplicateOfDoneIntent(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "planner")

	first := callGuardTool(t, tsx.addIntent(), `{"summary":"Probe /api/v1/users for IDOR via sequential IDs"}`)
	if first.IsError {
		t.Fatalf("create first intent: %s", first.Flatten())
	}
	nodes, err := ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("list intents: err=%v count=%d", err, len(nodes))
	}
	if err := ts.SetIntentState(nodes[0].ID, "done"); err != nil {
		t.Fatalf("mark done: %v", err)
	}

	dup := callGuardTool(t, tsx.addIntent(), `{"summary":"probe /api/v1/users for IDOR via sequential IDs!!!"}`)
	if !dup.IsError || !strings.Contains(dup.Flatten(), "evidence delta") {
		t.Fatalf("expected churn rejection citing evidence delta, got: %s", dup.Flatten())
	}
	if !strings.Contains(dup.Flatten(), "duplicate of intent #") {
		t.Fatalf("expected duplicate of intent error, got: %s", dup.Flatten())
	}
}

func TestAddIntentAcceptsDistinctSummary(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "planner")

	first := callGuardTool(t, tsx.addIntent(), `{"summary":"Probe /api/v1/users for IDOR via sequential IDs"}`)
	if first.IsError {
		t.Fatalf("create first intent: %s", first.Flatten())
	}
	nodes, err := ts.ListByKind(db.KindIntent, 10)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("list intents: err=%v count=%d", err, len(nodes))
	}
	if err := ts.SetIntentState(nodes[0].ID, "done"); err != nil {
		t.Fatalf("mark done: %v", err)
	}

	distinct := callGuardTool(t, tsx.addIntent(), `{"summary":"Enumerate S3 buckets via DNS wordlist on assets.example.com"}`)
	if distinct.IsError {
		t.Fatalf("distinct intent should be accepted: %s", distinct.Flatten())
	}
}

func TestAddIntentRejectsDuplicateOfOpenIntentAvoidingDoubleDispatch(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "planner")

	first := callGuardTool(t, tsx.addIntent(), `{"summary":"Fetch robots.txt and sitemap.xml from the apex host"}`)
	if first.IsError {
		t.Fatalf("create open intent: %s", first.Flatten())
	}

	dup := callGuardTool(t, tsx.addIntent(), `{"summary":"fetch robots.txt and sitemap.xml from the apex host"}`)
	if !dup.IsError || !strings.Contains(dup.Flatten(), "duplicate of intent #") {
		t.Fatalf("open duplicate must be rejected to avoid double-dispatch, got: %s", dup.Flatten())
	}
}

func TestAddIntentRejectsLongCommonPrefixDuplicate(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "planner")

	base := "Investigate budget-cut successor probe on /admin/export for missing authz checks across tenant boundaries with crafted org ids"
	if len(normalizeIntentChurnSummary(base)) < intentChurnPrefixMin {
		t.Fatalf("test fixture too short after normalize: %d", len(normalizeIntentChurnSummary(base)))
	}
	body1, _ := json.Marshal(map[string]any{"summary": base + " — round 1"})
	first := callGuardTool(t, tsx.addIntent(), string(body1))
	if first.IsError {
		t.Fatalf("create first: %s", first.Flatten())
	}
	nodes, _ := ts.ListByKind(db.KindIntent, 10)
	_ = ts.SetIntentState(nodes[0].ID, "exhausted")

	body2, _ := json.Marshal(map[string]any{"summary": base + " — round 2 with minor tweak"})
	dup := callGuardTool(t, tsx.addIntent(), string(body2))
	if !dup.IsError || !strings.Contains(dup.Flatten(), "duplicate of intent #") {
		t.Fatalf("expected long-prefix churn rejection, got: %s", dup.Flatten())
	}
}

func TestNormalizeIntentChurnSummary(t *testing.T) {
	a := normalizeIntentChurnSummary("Probe /API/v1/Users!!!")
	b := normalizeIntentChurnSummary("  probe   /api/v1/users  ")
	if a != b {
		t.Fatalf("normalize mismatch: %q vs %q", a, b)
	}
	if a != "probe api v1 users" {
		t.Fatalf("got %q", a)
	}
	if got := normalizeIntentChurnSummary("Enumerate changelly.com subdomains"); got != "enumerate changelly.com subdomains" {
		t.Fatalf("dots must survive normalize, got %q", got)
	}
}

func TestIntentChurnSummariesMatchPrefixAndExact(t *testing.T) {
	base := strings.Repeat("probe authz export tenant ", 6) // >80 normalized chars
	a := normalizeIntentChurnSummary(base + "round1")
	b := normalizeIntentChurnSummary(base + "round2")
	if !intentChurnSummariesMatch(a, b) {
		t.Fatalf("expected prefix match for %q / %q", a, b)
	}
	if !intentChurnSummariesMatch(a, a) {
		t.Fatal("exact match failed")
	}
	if intentChurnSummariesMatch("short a", "short b") {
		t.Fatal("short distinct summaries must not match")
	}
}

func TestAddIntentRejectsSubdomainParaphraseDuplicates(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "planner")
	first := callGuardTool(t, tsx.addIntent(), `{"summary":"Enumerate and test untested changelly.com subdomains discovered in recon"}`)
	if first.IsError {
		t.Fatalf("first intent: %s", first.Flatten())
	}
	nodes, _ := ts.ListByKind(db.KindIntent, 10)
	_ = ts.SetIntentState(nodes[0].ID, "exhausted")

	for _, summary := range []string{
		"Deep enumeration of remaining untested changelly.com subdomains",
		"Live-host triage of ~130 untested changelly.com subdomains",
		"Continue the blocked subdomain-depth enumeration on changelly.com",
	} {
		dup := callGuardTool(t, tsx.addIntent(), `{"summary":"`+summary+`"}`)
		if !dup.IsError || !strings.Contains(dup.Flatten(), "duplicate of intent #") {
			t.Fatalf("expected duplicate for %q, got %s", summary, dup.Flatten())
		}
	}
}

func TestAddIntentAllowsDistinctHostAngle(t *testing.T) {
	ts := guardTaskStore(t)
	tsx := NewToolSet(ts, "planner")
	first := callGuardTool(t, tsx.addIntent(), `{"summary":"PostHog telemetry read on api.changelly.com for idor"}`)
	if first.IsError {
		t.Fatal(first.Flatten())
	}
	nodes, _ := ts.ListByKind(db.KindIntent, 10)
	_ = ts.SetIntentState(nodes[0].ID, "done")

	ok := callGuardTool(t, tsx.addIntent(), `{"summary":"Fuzz /api/signup/precheck invite codes on app.changelly.com"}`)
	if ok.IsError {
		t.Fatalf("distinct angle should pass: %s", ok.Flatten())
	}
}

func TestIntentChurnAssetKeyStable(t *testing.T) {
	if got, want := intentChurnAssetKey([]int64{3, 1, 2}), "1,2,3"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if intentChurnAssetKey(nil) != "" {
		t.Fatal("empty assets should key empty")
	}
}
