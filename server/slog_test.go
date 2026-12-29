package server

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestSinkHandlerFormatsForParseLog(t *testing.T) {
	before := logSink.seq
	h := &sinkHandler{}
	err := h.Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelWarn, "[traffic] dial failed", 0))
	if err != nil {
		t.Fatal(err)
	}
	lines, _ := logSink.recent(before, 1)
	if len(lines) != 1 {
		t.Fatalf("expected 1 line, got %d", len(lines))
	}
	l := lines[0]
	if l.Level != "warn" || l.Tag != "traffic" {
		t.Fatalf("level/tag = %q/%q, want warn/traffic", l.Level, l.Tag)
	}
	if !strings.Contains(l.Text, "dial failed") {
		t.Fatalf("text missing message: %q", l.Text)
	}
}

func TestSinkHandlerWritesAttrs(t *testing.T) {
	before := logSink.seq
	r := slog.NewRecord(time.Now(), slog.LevelError, "[pg] query failed", 0)
	r.AddAttrs(slog.String("err", "boom"), slog.Int("rows", 3))
	if err := (&sinkHandler{}).Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	lines, _ := logSink.recent(before, 1)
	if len(lines) != 1 {
		t.Fatalf("expected 1 line, got %d", len(lines))
	}
	if !strings.Contains(lines[0].Text, "err=boom") || !strings.Contains(lines[0].Text, "rows=3") {
		t.Fatalf("attrs missing from text: %q", lines[0].Text)
	}
}
