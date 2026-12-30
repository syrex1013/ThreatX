package agent

import (
	"context"
	"sync"
	"time"
)

// LLMWaitClock tracks wall-clock time spent waiting on LLM provider calls
// (slow streams, retry backoff, failover) so a worker's per-run MaxDuration
// measures active execution instead of provider latency. Overlapping waits
// count once. Safe for concurrent use.
type LLMWaitClock struct {
	mu          sync.Mutex
	pausedTotal time.Duration
	waiters     int
	pauseStart  time.Time
}

// NewLLMWaitClock builds an empty clock.
func NewLLMWaitClock() *LLMWaitClock { return &LLMWaitClock{} }

// Begin marks the start of an LLM wait window. Call the returned func when the
// window ends (idempotent).
func (c *LLMWaitClock) Begin() func() {
	if c == nil {
		return func() {}
	}
	now := time.Now()
	c.mu.Lock()
	if c.waiters == 0 {
		c.pauseStart = now
	}
	c.waiters++
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			c.waiters--
			if c.waiters == 0 {
				c.pausedTotal += time.Since(c.pauseStart)
			}
			c.mu.Unlock()
		})
	}
}

// Paused returns the total time spent in LLM wait windows so far, including a
// wait currently in progress. It is suitable for harness QueryInput.PausedTime.
func (c *LLMWaitClock) Paused() time.Duration {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waiters > 0 {
		return c.pausedTotal + time.Since(c.pauseStart)
	}
	return c.pausedTotal
}

type llmWaitClockKey struct{}

// WithLLMWaitClock attaches a wait clock to ctx so the LLM routing layer can
// mark provider/backoff/failover windows as paused time.
func WithLLMWaitClock(ctx context.Context, c *LLMWaitClock) context.Context {
	if c == nil {
		return ctx
	}
	return context.WithValue(ctx, llmWaitClockKey{}, c)
}

// LLMWaitClockFrom returns the clock attached to ctx, if any.
func LLMWaitClockFrom(ctx context.Context) *LLMWaitClock {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(llmWaitClockKey{}).(*LLMWaitClock)
	return c
}

// BeginLLMWait pauses the run budget clock attached to ctx for one LLM wait
// window. No-op (returns a no-op func) when no clock is attached.
func BeginLLMWait(ctx context.Context) func() {
	c := LLMWaitClockFrom(ctx)
	if c == nil {
		return func() {}
	}
	return c.Begin()
}
