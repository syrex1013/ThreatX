package agent

import (
	"context"

	"github.com/syrex1013/ThreatX/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// TrafficCaptureChecker is implemented by a FindingRecorder that owns the live
// traffic capture (the host's evidence store). Plan() hands it to prove_goal so
// a finding's bound traffic_ref must still exist in that capture. Without it,
// finding proofs are refused (#124, P4.3).
type TrafficCaptureChecker interface {
	TrafficExists(ctx context.Context, trafficID string) (bool, error)
}

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }

// FindingRecordedHook runs after a finding is successfully persisted. The host
// uses it for post-record automation (auto-retest queueing). Best-effort: hook
// errors never fail the recording.
type FindingRecordedHook func(findingID int64, severity string)

func (t *ToolSet) SetFindingRecordedHook(h FindingRecordedHook)   { t.findingRecordedHook = h }
func (w *Worker) SetFindingRecordedHook(h FindingRecordedHook)    { w.findingRecordedHook = h }
func (p *Planner) SetFindingRecordedHook(h FindingRecordedHook)   { p.findingRecordedHook = h }
func (m *MainAgent) SetFindingRecordedHook(h FindingRecordedHook) { m.findingRecordedHook = h }
