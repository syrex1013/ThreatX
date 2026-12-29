package server

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// sinkHandler adapts slog to the log sink so structured records reach the
// same ring buffer, SSE fan-out and server_logs table as log.Printf lines.
// It emits the "LEVEL [tag] message key=value" shape parseLog already
// understands; the tag is the [tag] prefix callers put in the message.
type sinkHandler struct {
	attrs []slog.Attr
}

func (h *sinkHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *sinkHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(slogLevelWord(r.Level))
	b.WriteByte(' ')
	b.WriteString(r.Message)
	// Pre-formatted attrs first (WithAttrs), then the record's own.
	for _, a := range h.attrs {
		writeAttr(&b, a)
	}
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(&b, a)
		return true
	})
	b.WriteByte('\n')
	_, _ = logSink.Write([]byte(b.String()))
	return nil
}

func (h *sinkHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cp := *h
	cp.attrs = append(append([]slog.Attr{}, h.attrs...), attrs...)
	return &cp
}

func (h *sinkHandler) WithGroup(string) slog.Handler { return h }

func slogLevelWord(l slog.Level) string {
	switch {
	case l >= slog.LevelError:
		return "ERROR"
	case l >= slog.LevelWarn:
		return "WARN"
	case l >= slog.LevelInfo:
		return "INFO"
	default:
		return "DEBUG"
	}
}

func writeAttr(b *strings.Builder, a slog.Attr) {
	if a.Equal(slog.Attr{}) {
		return
	}
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		for _, ga := range v.Group() {
			writeAttr(b, ga)
		}
		return
	}
	fmt.Fprintf(b, " %s=%s", a.Key, v.String())
}
