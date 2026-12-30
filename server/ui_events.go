package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
)

type uiEvents struct {
	mu        sync.Mutex
	listening bool
	streams   map[chan string]struct{}
}

func (e *uiEvents) listen(ctx context.Context, database *sql.DB) {
	for ctx.Err() == nil {
		conn, err := database.Conn(ctx)
		if err == nil {
			_ = conn.Raw(func(raw any) error {
				pg := raw.(*stdlib.Conn).Conn()
				if _, err := pg.Exec(ctx, "LISTEN threatx_ui_changes"); err != nil {
					return driver.ErrBadConn
				}
				e.mu.Lock()
				e.listening = true
				e.mu.Unlock()
				for {
					n, err := pg.WaitForNotification(ctx)
					if err != nil {
						return driver.ErrBadConn
					}
					switch n.Payload {
					case "tasks", "findings", "engagements", "assets", "reports", "conversations", "notifications", "approvals":
						e.publish(n.Payload)
					}
				}
			})
			_ = conn.Close()
		}
		e.mu.Lock()
		e.listening = false
		for ch := range e.streams {
			delete(e.streams, ch)
			close(ch)
		}
		e.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (s *Server) invalidateUITopic(topic string) {
	s.uiEvents.publish(topic)
}

func (e *uiEvents) publish(topic string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for ch := range e.streams {
		select {
		case ch <- topic:
		default:
			// A stalled client will reconcile on reconnect.
			delete(e.streams, ch)
			close(ch)
		}
	}
}

func (s *Server) streamUIEvents(w http.ResponseWriter, r *http.Request) {
	token := extractToken(r)
	if !s.sessionOK(token) {
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	e := &s.uiEvents
	e.mu.Lock()
	if !e.listening {
		e.mu.Unlock()
		writeErr(w, http.StatusServiceUnavailable, "UI events unavailable")
		return
	}
	ch := make(chan string, 16)
	if e.streams == nil {
		e.streams = make(map[chan string]struct{})
	}
	e.streams[ch] = struct{}{}
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.streams, ch)
		e.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	fmt.Fprint(w, "event: resync\ndata: {}\n\n")
	flusher.Flush()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case topic, ok := <-ch:
			if !ok || !s.sessionOK(token) {
				return
			}
			fmt.Fprintf(w, "event: invalidate\ndata: {\"topics\":[%q]}\n\n", topic)
		case <-heartbeat.C:
			if !s.sessionOK(token) {
				return
			}
			fmt.Fprint(w, "event: heartbeat\ndata: {}\n\n")
		}
		flusher.Flush()
	}
}
