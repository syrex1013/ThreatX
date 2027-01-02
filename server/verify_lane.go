package server

import (
	"fmt"
	"log/slog"

	"sync"
)

// speculativeVerifyLane runs post-record verification/retest automation in a
// bounded background lane so the worker's report_finding call never blocks on
// retests or an external A2A verifier. Duplicate jobs for the same finding are
// coalesced while one is queued or running.
type speculativeVerifyLane struct {
	queue  chan verifyJob
	active sync.Map // findingID(int64) -> struct{}
}

type verifyJob struct {
	findingID int64
	fn        func()
}

func newSpeculativeVerifyLane(workers, queueSize int) *speculativeVerifyLane {
	if workers <= 0 {
		workers = 4
	}
	if queueSize <= 0 {
		queueSize = 256
	}
	l := &speculativeVerifyLane{queue: make(chan verifyJob, queueSize)}
	for i := 0; i < workers; i++ {
		go l.worker()
	}
	return l
}

func (l *speculativeVerifyLane) worker() {
	for job := range l.queue {
		func() {
			defer func() {
				if r := recover(); r != nil {
					slog.Info(fmt.Sprintf("[verify-lane] finding %d panic: %v", job.findingID, r))
				}
				l.active.Delete(job.findingID)
			}()
			job.fn()
		}()
	}
}

// Submit queues fn for findingID unless a job for it is already in flight.
func (l *speculativeVerifyLane) Submit(findingID int64, fn func()) bool {
	if l == nil || fn == nil {
		return false
	}
	if _, loaded := l.active.LoadOrStore(findingID, struct{}{}); loaded {
		return false
	}
	select {
	case l.queue <- verifyJob{findingID: findingID, fn: fn}:
		return true
	default:
		l.active.Delete(findingID)
		slog.Info(fmt.Sprintf("[verify-lane] queue full, dropping verification for finding %d", findingID))
		return false
	}
}
