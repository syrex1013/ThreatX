package oob

import (
	"strings"
	"testing"
)

func TestCanaryRegistryIssueScanClear(t *testing.T) {
	reg := NewCanaryRegistry()
	c1, err := reg.Issue(7, "profile.display_name")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if !strings.HasPrefix(c1.Marker, "thx-") || c1.TaskID != 7 {
		t.Fatalf("unexpected canary: %+v", c1)
	}
	c2, _ := reg.Issue(8, "comment.body")
	hits := reg.Scan("rendered admin view contains " + c1.Marker + " and " + c2.Marker)
	if len(hits) != 2 {
		t.Fatalf("want 2 hits, got %d: %+v", len(hits), hits)
	}
	if len(reg.List(7)) != 1 || len(reg.List(8)) != 1 {
		t.Fatalf("task scoping broken")
	}
	reg.ClearTask(7)
	if _, ok := reg.Lookup(c1.Marker); ok {
		t.Fatalf("marker survived ClearTask")
	}
	if got := reg.Scan("no marker here"); len(got) != 0 {
		t.Fatalf("unexpected hits: %+v", got)
	}
}
