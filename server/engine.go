package server

import (
	"log/slog"

	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/intercept"
	"github.com/syrex1013/ThreatX/sandbox"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503, parent exploration does not exist)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error (provider/API failure: LLM-layer transient retries exhausted, or the
// stream broke midway after starting). A work that ends this way is neither
// "tried but unfinished" nor a real failure — it is external jitter, so permanently blocking it
// would waste an intent; this terminal state gets a few extra reruns with backoff, and a pause/kill/cancel arriving mid-retry yields to its branch at once.
const (
	modelErrorRetries      = 2               // extra reruns after a model_error finish
	modelErrorRetryBackoff = 3 * time.Second // backoff before each retry
	// stalledSessionRetries bounds fresh-session reruns when a run's protected
	// context no longer fits the window (ErrNoaBudget) or it ended completed with
	// only thinking and nothing written back. The refusal repeats on the same
	// conversation, so the intent's session is reset before each retry.
	stalledSessionRetries  = 2
	workControlWaitTimeout = 30 * time.Second
)

// Deterministic blocked-intent revive cadence (A1): how often a blocked
// worker_error intent is requeued to open, and how long an intent must have
// sat blocked before a revive re-claims it. Each revive is counted; after
// reviveAttemptsCap revives without a done settlement, the intent stays
// blocked for the planner.
const (
	reviveBlockedEvery    = 2 * time.Minute
	minReviveBlockedAfter = 5 * time.Minute
	reviveAttemptsCap     = 3
)

// minRetryRunRemain is the smallest remaining wall-clock that must be left in a
// run for a model_error retry to be worth attempting: the backoff plus enough
// time for the fresh run to make real progress instead of dying at the hard
// deadline and blocking the intent again. Runs without a deadline always retry.
const minRetryRunRemain = 15 * time.Second

// retryRunRemainOK reports whether the work run still has (backoff + min) left
// before its hard deadline.
func retryRunRemainOK(ctx context.Context, backoff time.Duration) bool {
	dl, ok := ctx.Deadline()
	if !ok {
		return true
	}
	return time.Until(dl) > backoff+minRetryRunRemain
}

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
// A NOA budget refusal is deterministic and never reached the provider, so a
// rerun would only fail the same way.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err) && !errors.Is(err, agent.ErrNoaBudget)
}

// stalledSessionReason names why a run needs a fresh session, or "" when it
// does not. A NOA budget refusal and an idle (thinking-only, nothing written)
// completion both repeat on the same conversation, so only resetting the
// session lets the intent move again instead of ending blocked/exhausted.
func stalledSessionReason(reason harness.TerminalReason, err error, finalText, stopReason string, wrote agent.WriteCounts) string {
	if errors.Is(err, agent.ErrNoaBudget) {
		return "noa context budget"
	}
	if err == nil && agent.IdleIncomplete(reason, finalText, stopReason, wrote) {
		return "idle completion with nothing written"
	}
	return ""
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	statefulGuardOnce sync.Once
	statefulGuard     *intercept.StatefulTargetGuard
	sandboxClient     SandboxClient
	sandboxMode       string
	sandboxDataDir    string
	m                 *Manager
	debounce          time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	started  sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	// quiet-mode (#79): open-goal fingerprint recorded at the end of the last
	// completed planning round, per task. Edge-triggered rounds are skipped
	// while it is unchanged and work is still in flight.
	goalFP       sync.Map // taskID -> string (sorted open-goal ids joined)
	paused       sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting     sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	killDataDir  string
	killExecPriv ExecPrivilege
	dropCnt      sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu sync.Mutex
	draining  bool
	runtimes  map[string]*taskRuntime

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// Task-level timeout (see docs/task-timeout-and-settle-design.md):
	settling     sync.Map // taskID -> bool, the task has entered the settlement sequence (stop dispatching/claiming intents)
	deadline     sync.Map // taskID -> int64 unix, absolute deadline (stamped on first run; 0/missing = no limit)
	stamped      sync.Map // taskID -> bool, whether first_run_at has been stamped (once per process)
	inflight     sync.Map // taskID -> *int64, count of in-flight planner.Plan + worker.Execute (for drain)
	coordStarted sync.Map // taskID -> bool, whether the deadline coordinator has started (deduplicated across Run/reload)
	budgets      sync.Map // taskID -> *agent.BudgetLedger, run budget meter (nil = no budget configured; see engine_budget.go)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness func() bool
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel context.CancelCauseFunc
	done   chan error
	action string // user action: pause | cancel
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// SetSandbox configures the runner client and mode used by the engine.
func (e *Engine) SetSandbox(client SandboxClient, mode, dataDir string) {
	e.sandboxClient = client
	e.sandboxMode = mode
	e.sandboxDataDir = dataDir
}

// teardownSandboxTask removes the task's worker/proxy/network. Pause and stop
// used to only Kill processes inside the worker, which left idle containers Up
// for hours. Delete recreates cleanly on the next Exec.
func (e *Engine) teardownSandboxTask(taskID string) {
	if e.sandboxClient == nil || e.sandboxMode != sandbox.ModeRequired {
		return
	}
	dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := e.sandboxClient.Delete(dctx, taskID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		slog.Info(fmt.Sprintf("[sandbox] delete task %s containers: %v", taskID, err))
	}
}

// prewarmSandbox triggers the runner's lazy per-task container/network/proxy
// creation ahead of the first tool call. It is a no-op when the sandbox is off
// or the task is being deleted.
func (e *Engine) prewarmSandbox(ctx context.Context, t *Task) {
	if e == nil || t == nil || e.sandboxClient == nil || e.sandboxMode != sandbox.ModeRequired || e.IsDeleting(t.ID) {
		return
	}
	taskNum, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskNum <= 0 {
		return
	}
	var pg *db.DB
	if e.m != nil {
		pg = e.m.pg
	}
	if pg == nil {
		return
	}
	domains, cidrs := loadTaskSandboxScope(pg, taskNum)
	pctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if _, err := e.sandboxClient.Exec(pctx, t.ID, sandbox.ExecRequest{
		Argv: []string{"true"}, TimeoutMS: 10000, ScopeDomains: domains, ScopeCIDRs: cidrs,
	}); err != nil {
		slog.Info(fmt.Sprintf("[sandbox] prewarm task %s failed (first Exec will retry): %v", t.ID, err))
	}
}

func (e *Engine) withTaskSandbox(ctx context.Context, taskID string) context.Context {
	if e.sandboxMode != sandbox.ModeRequired {
		return ctx
	}
	var pg *db.DB
	if e.m != nil {
		pg = e.m.pg
	}
	return agent.WithSandboxRunInfo(ctx, taskSandboxRunInfo(pg, e.sandboxDataDir, taskID))
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
// SetKillSwitchConfig configures the data directory and executor privilege used
// by Pause/BeginDelete to terminate escaped local child trees (setsid/nohup/daemons).
func (e *Engine) SetKillSwitchConfig(dataDir string, priv ExecPrivilege) {
	e.killDataDir = dataDir
	e.killExecPriv = priv
}

func (e *Engine) killLocalTask(taskID string) {
	taskDir := ""
	if e.killDataDir != "" && taskID != "" {
		taskDir = filepath.Join(e.killDataDir, "tasks", taskID)
	}
	_ = KillLocalTaskProcesses(taskDir, e.killExecPriv)
}

func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
	if e.sandboxMode == sandbox.ModeRequired {
		e.teardownSandboxTask(taskID)
	} else {
		e.killLocalTask(taskID)
	}
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	if e.sandboxMode == sandbox.ModeRequired {
		e.teardownSandboxTask(taskID)
	} else {
		e.killLocalTask(taskID)
	}
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	if e.draining {
		return nil
	}
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancelCause(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// Wait blocks until the task goroutines registered at the moment of the call,
// and every admitted task operation, have finished, or until ctx ends. It
// refuses new registrations and new beginTaskOperation calls first. Goroutines
// that were already running are cancelled with AbortShutdown. That cancel does
// not write a terminal task status, and an in-flight intent claim stays running
// so the next start can reset it to open. Detached chat runs are not in a task
// WaitGroup; they are counted in inflight and Wait stays until they return.
func (e *Engine) Wait(ctx context.Context) error {
	if e == nil {
		return nil
	}
	e.runtimeMu.Lock()
	e.draining = true
	groups := make([]*sync.WaitGroup, 0, len(e.runtimes))
	for _, rt := range e.runtimes {
		if rt == nil {
			continue
		}
		if rt.cancel != nil {
			rt.cancel(agent.AbortShutdown)
		}
		groups = append(groups, &rt.wg)
	}
	e.runtimeMu.Unlock()
	for _, wg := range groups {
		if err := waitGroup(ctx, wg); err != nil {
			return err
		}
	}
	for e.inflightTotal() > 0 {
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

func waitGroup(ctx context.Context, wg *sync.WaitGroup) error {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.teardownSandboxTask(taskID)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel(agent.AbortTaskDeleted)
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.budgets.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context. It leaves the planner recovery state
// (planner_progress) alone: automatic resumes (a compensated pause or
// admission, a queue start) must not clear needs_attention. An operator resume
// calls ResumePlanning after it.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	t.Notify()
}

// ResumePlanning clears the planner recovery state (planner_progress) and
// nudges a fresh planning round, leaving the pause and admission state alone.
// Only operator actions call it, after Resume: the resume task control (whose
// admission resumes the task, or queues it) and resume_planning.
func (e *Engine) ResumePlanning(t *Task) {
	if t == nil || e.IsDeleting(t.ID) {
		return
	}
	if t.Store != nil {
		// A round still running can save its failure after this reset; it
		// sees the counter change and clears the state again (plannerLoop).
		t.planResets.Add(1)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := t.Store.ResetPlanningProgress(ctx); err != nil {
			slog.Info(fmt.Sprintf("[planner] task %s could not clear recovery state on resume: %v", t.ID, err))
		}
		cancel()
	}
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

func NewEngine(m *Manager) *Engine {
	enableLocalKillSubreaper()
	return &Engine{m: m, debounce: 300 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}}
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	return e.ControlWorkWithCause(ctx, intentID, action, nil)
}

// ControlWorkWithCause requests a pause/cancel with an optional explicit AbortCause
// (e.g. agent.AbortOperatorHandoff for ask_operator pauses).
func (e *Engine) ControlWorkWithCause(ctx context.Context, intentID int64, action string, customCause error) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: intent %d currently has no running work (it may have finished or was never claimed)", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: intent %d is executing the %s operation", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := customCause
	if cause == nil {
		cause = error(agent.AbortWorkPausedByUser)
		if action == "cancel" {
			cause = agent.AbortWorkCancelledByUser
		}
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("waiting for intent %d %s to settle: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("waiting for intent %d %s to settle: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("steering message must not be empty")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("intent %d currently has no running work (it may have finished or was never claimed)", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// Idle-turn continuation lives on the outer agent.WrapIdleTurnHooks layer.
type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// budget meters this intent's run (nil = no budget). Once exhausted, every tool
	// but the write-back ones is refused with the wrap-up instruction.
	budget *agent.IntentMeter
}

// Default number of reruns for idle turns, kept aligned with the SDK empty-response
// retry default. See Engine.emptyTurnNudgeLimit and agent.DefaultIdleTurnNudges.
const defaultEmptyTurnNudges = agent.DefaultIdleTurnNudges

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if msg, ok := h.drain(); ok {
		return true, "[Planner real-time steering] " + msg +
			"\n(This is the planner's immediate instruction for this intent; the tool call was not executed — adjust your next step accordingly. If it conflicts with your current plan, this takes precedence.)", nil
	}
	if h.budget != nil && agent.BudgetWrapupBlocks(name) && h.budget.Exhausted() {
		return true, agent.WorkerBudgetWrapup, nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

func (h steerHooks) FireSessionStart(ctx context.Context) {
	if f, ok := h.inner.(interface{ FireSessionStart(context.Context) }); ok {
		f.FireSessionStart(ctx)
	}
}

func (h steerHooks) FireUserPromptSubmit(ctx context.Context, prompt string) string {
	if f, ok := h.inner.(interface {
		FireUserPromptSubmit(context.Context, string) string
	}); ok {
		return f.FireUserPromptSubmit(ctx, prompt)
	}
	return ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("intent %d currently has no running work (it may have finished or was never claimed)", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "Running" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("no summary").
		// Everything needed to analyze the root cause goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK diagnostic query failed (store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK diagnosis: store.expID=%d task.ExpID=%d exploration exists=%v tasks referencing it=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		slog.Info(fmt.Sprintf("[activity] task %s dropping activity record (%d dropped for this task so far) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag))
		if t.Store != nil {
			if qerr := t.Store.EnqueueActivity(r, err.Error()); qerr != nil {
				slog.Info(fmt.Sprintf("[activity] task %s outbox: %v", t.ID, qerr))
			}
		}
		// The row has no database id. Publish an error copy so a live session
		// does not stay on "Running" while the original return value is unchanged.
		notice := r
		notice.IsError = true
		if notice.Summary == "" {
			notice.Summary = "activity was not stored"
		} else {
			notice.Summary += " (not stored)"
		}
		if e.bc != nil {
			e.bc.Publish(t.ID, notice)
		}
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				slog.Info(fmt.Sprintf("[activity] task %s write retry %d succeeded (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool))
			}
			return id, nil
		}
		slog.Info(fmt.Sprintf("[activity] task %s write failed (attempt %d/3, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err))
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	if e.sandboxMode == sandbox.ModeRequired {
		if e.sandboxClient == nil {
			slog.Info(fmt.Sprintf("[sandbox] refusing to start task %s: runner client unavailable (THREATX_SANDBOX=required)", t.ID))
			e.paused.Store(t.ID, true)
			return
		}
		hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		h, err := e.sandboxClient.Health(hctx)
		cancel()
		if err != nil || !h.OK || !h.Docker {
			slog.Info(fmt.Sprintf("[sandbox] refusing to start task %s: runner unavailable (err=%v ok=%v docker=%v)", t.ID, err, h.OK, h.Docker))
			e.paused.Store(t.ID, true)
			if t.Store != nil {
				_, _ = t.Store.AppendActivity(db.Activity{
					Kind:    "system",
					IsError: true,
					Summary: "sandbox runner unavailable (THREATX_SANDBOX=required): task paused, no local fallback",
				})
			}
			return
		}
	} else if e.sandboxMode == sandbox.ModeOff && t.Store != nil {
		_, _ = t.Store.AppendActivity(db.Activity{
			Kind:    "system",
			Summary: "sandbox=off: task running without container sandbox (THREATX_SANDBOX=off)",
		})
	}
	workers := e.m.Workers()
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 3+workers)
	e.deleteMu.RUnlock()
	if rt == nil {
		e.started.Delete(t.ID)
		return
	}
	// Zero-LLM deterministic bootstrap: populate the asset graph and route
	// catalog before the planner's first round (bounded so an unreachable target
	// cannot stall startup). Idempotent per task via the bootstrap fact.
	if t.Store != nil {
		bctx, bcancel := context.WithTimeout(ctx, 8*time.Second)
		e.bootstrapTask(bctx, t)
		bcancel()
	}
	e.touch(t.ID)
	autoCtx, autoCancel := context.WithTimeout(ctx, 45*time.Second)
	// Async: the catalog crawl can hold the calling goroutine for the full 45s
	// window when scoped hosts are unreachable; Engine.Run must not block on it.
	go func() {
		defer autoCancel()
		e.seedOffenseAutouse(autoCtx, t)
	}()
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	runTaskRoutine(rt, func(loopCtx context.Context) { e.claimSweepLoop(loopCtx, t) })
	runTaskRoutine(rt, func(loopCtx context.Context) { e.reviveBlockedLoop(loopCtx, t) })
	for i := 0; i < workers; i++ {
		name := fmt.Sprintf("work#%d", i+1)
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, name) })
	}
	e.startDeadlineCoordinator(ctx, t) // task-level timeout timer (only when timeout>0; deduplicated)
	// Pre-warm the per-task sandbox container/proxy in the background so the
	// first Bash tool call does not pay the full cold-create latency. Bounded and
	// cancellable; failures are non-fatal (the first Exec retries ensureTask).
	if workers > 0 && e.sandboxClient != nil && e.sandboxMode == sandbox.ModeRequired {
		go func() {
			if !e.beginTaskOperation(t.ID) {
				return
			}
			defer e.decInflight(t.ID)
			e.prewarmSandbox(ctx, t)
		}()
	}
	// Kick the first planning round only when there are no active intents at all
	// (open+running). For a task with seeded intents: the seed is already open, or the
	// worker just started above has claimed it as running first — both count as "work
	// exists", so skip the first planner round: the worker runs the seed intent directly and NotifyDone/heartbeat wakes the planner when done.
	// ⚠️ Do not use Frontier (counts only open): a worker claiming (open→running) races with this check and would kick spuriously. After a restart-driven auto-recovery only running intents may remain — skip then too.
	if has, _ := t.Store.HasRunnableOrRunningIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// plannerHeartbeatInterval parses a task's planner heartbeat interval.
// db.CreateTask already normalizes it (anything below 600 is raised to 600); this is one more safety net against abnormal in-memory values.
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // floor = default = 600 (10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// resetPlannerTimer safely re-arms a Timer that may already have fired (the standard Stop→drain→Reset pattern).
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

// quietSkipEdge reports whether an edge-triggered planning round should be
// dropped (#79): the open-goal set is unchanged since the last completed round
// AND a claimable open intent remains. Fails open (false) on any store error:
// when in doubt, plan, preserving the pre-quiet-mode behavior.
func (e *Engine) quietSkipEdge(t *Task) bool {
	fp, err := t.Store.OpenGoalFingerprint()
	if err != nil {
		return false
	}
	if cur, ok := e.goalFP.Load(t.ID); !ok || cur.(string) != fp {
		return false
	}
	// Skip only when workers have claimable OPEN work. If open == 0 while
	// intents are still running, free worker lanes are starved and the planner
	// must wake immediately to dispatch more work.
	active, err := t.Store.CountReadyIntents()
	return err == nil && active > 0
}

// plannerGateContext tags a planning round's context for the target gate: the
// task, the "planner" lane (so an approval request raised from the round shows
// inline in the planner transcript) and the approval scope. wait bounds how long
// a gated call may wait for a human decision.
func (e *Engine) plannerGateContext(ctx context.Context, t *Task, wait time.Duration) context.Context {
	emit := func(a db.Activity) {
		a.Worker = "planner"
		e.emitActivity(t, a)
	}
	ctx = intercept.WithTaskContext(ctx, t.ID, "planner", emit)
	if sg := e.statefulGuardForTask(); sg != nil {
		ctx = intercept.WithStatefulGuard(ctx, sg)
	}
	return intercept.WithTargetScope(ctx, t.targetScope(wait))
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// Heartbeat deadlines are independent of edge traffic. Quiet-mode skips
	// cannot keep postponing the periodic supervision of an otherwise idle task.
	heartbeat := time.NewTicker(interval)
	defer heartbeat.Stop()
	// lastRoundEnd is when the last real planning round returned. A ticker
	// holds a tick that fires while a round runs; delivered when the round
	// ends, it would start a second round at once (staleHeartbeat).
	var lastRoundEnd time.Time
	recovery := time.NewTimer(time.Hour)
	recovery.Stop()
	defer recovery.Stop()
	var recoveryC <-chan time.Time
	armRecovery := func() {
		recovery.Stop()
		recoveryC = nil
		if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		state, err := t.Store.PlanningProgress(ctx)
		if err != nil || state.NextCheck == nil {
			if err == nil && state.State == "needs_attention" {
				e.settleIfPlanningStopped(ctx, t)
			}
			return
		}
		delay := time.Until(*state.NextCheck)
		if delay < time.Second {
			delay = time.Second
		}
		resetPlannerTimer(recovery, delay)
		recoveryC = recovery.C
	}
	armRecovery()

	// runRound runs one planning round (with debounce coalescing + the guards). src is only used to tell the trigger source apart in logs.
	runRound := func(src string) {
		mode := e.taskExecutionMode(t)
		// debounce: coalesce a burst of changes into one planning round
		debounce := e.debounce
		if fastCTF(mode) && (debounce <= 0 || debounce > fastCTFPlannerDebounce) {
			debounce = fastCTFPlannerDebounce
		}
		if src == "starvation" {
			debounce = 0
		}
		timer := time.NewTimer(debounce)
	drain:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return // idle until LLM configured
		}
		if e.IsPaused(t.ID) {
			return // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		// Task-level timeout settlement in progress: drop ordinary wake-ups — neither
		// worker settlement write-backs nor Resume's Notify trigger regular planning rounds; the final round is driven directly by the coordinator (settleTask), not here.
		if e.isSettling(t.ID) {
			return
		}
		// goalless (human direct-inject) branch: when the task has no open goals the
		// planner does not run — running it would re-judge met→cancelExec and kill intents
		// the user injected directly via the main agent. Whether to end is decided by the
		// frontier instead: open/running intents remain → stay running and wait silently; intents all drained → land in done. The whole branch is pure Go, triggers no LLM calls, and writes no planning-round marker.
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			t.drainTriggers() // discard accumulated done/finding triggers to avoid unbounded growth in long goalless sessions
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				// Frontier drained and no running intents → settle. Use the Guarded variant for
				// the CAS, to avoid stepping on concurrent pause/delete/timeout-settlement state transitions.
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "done", ""); err != nil {
					slog.Info(fmt.Sprintf("[goalless] task %s failed to settle into done: %v", t.ID, err))
				} else if won {
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
						Summary: "All goals have been met, the direct-injected intents have finished executing, and the task is over"})
				}
			}
			return // the goalless branch never enters planner.Plan
		}
		// Run budget (off by default): no worker affordable any more → the forced
		// wrap-up (once) instead of a normal round.
		if e.budgetStop(ctx, t) {
			return
		}
		allowed, progressErr := t.Store.PlanningAllowed(ctx, time.Now())
		if progressErr != nil {
			slog.Info(fmt.Sprintf("[planner] task %s cannot validate recovery state: %v", t.ID, progressErr))
			return
		}
		if !allowed {
			return
		}
		// quiet-mode (#79): an edge round is redundant while claimable open
		// intents remain and the open-goal set is unchanged since the last
		// completed round. Running-only work does not skip: free worker lanes
		// need a fresh plan. Drain the triggers so they do not accumulate.
		if src == "edge" && t.PlanQuietMode && e.quietSkipEdge(t) {
			t.drainTriggers()
			slog.Info(fmt.Sprintf("[planner] task %s quiet: work in flight, goals unchanged, edge round skipped", t.ID))
			return
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		e.stampFirstRun(t) // first real planning round → stamp first_run_at + compute the deadline (only for tasks with a timeout)
		e.touch(t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; carries the task deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		slog.Info(fmt.Sprintf("[planner] task %s planning… (trigger: %s)", t.ID, src))
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("Planning round %d", e.nextPlannerRound(t.ID))})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		triggers := t.drainTriggers()
		if src == "recovery" {
			if state, err := t.Store.PlanningProgress(ectx); err == nil && state.State == "stalled" {
				triggers = append(triggers, agent.TriggerEvent{Kind: "planning_recovery", Detail: state.Reason})
			}
		}
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		pctx := e.withTaskSandbox(e.budgetRoundCtx(e.plannerGateContext(ectx, t, targetWaitFor(mode, intercept.DefaultTargetWaitBound)), t, false), t.ID)
		pctx = db.WithTaskExecutionMode(pctx, &mode)
		pctx = agent.AttachJEPAFromEnv(pctx)
		pctx = agent.WithIdleTurnLimit(pctx, e.emptyTurnNudgeLimit())
		resets := t.planResets.Load()
		e.BeginLLMCall(t.ID)
		met, reason, err := planner.Plan(pctx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, t.TargetGuard.Hooks(), emit)
		e.EndLLMCall(t.ID)
		// A NOA budget refusal is deterministic for the planner conversation it
		// ran on: reset the planner session and plan once more so the task keeps
		// planning instead of erroring on every wake-up.
		if err != nil && errors.Is(err, agent.ErrNoaBudget) && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.IsDeleting(t.ID) {
			slog.Info(fmt.Sprintf("[planner] task %s hit the noa context budget, resetting the planner session and retrying: %v", t.ID, err))
			if rerr := planner.CheckpointAndResetSession(pctx, e.m.pg, t.Store.ID()); rerr != nil {
				slog.Info(fmt.Sprintf("[planner] task %s failed to reset the planner session: %v", t.ID, rerr))
			} else {
				e.BeginLLMCall(t.ID)
				met, reason, err = planner.Plan(pctx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, t.TargetGuard.Hooks(), emit)
				e.EndLLMCall(t.ID)
			}
		}
		lastRoundEnd = time.Now()
		// A Resume during this round cleared the recovery state, and the
		// round's failure may have written it back afterwards. The operator's
		// reset wins: clear it again and plan once more.
		if t.planResets.Load() != resets {
			if err := t.Store.ResetPlanningProgress(ctx); err != nil {
				slog.Info(fmt.Sprintf("[planner] task %s could not clear recovery state after a resume: %v", t.ID, err))
			}
			t.Notify()
		}
		switch {
		case err != nil && ectx.Err() == nil:
			slog.Info(fmt.Sprintf("[planner] task %s planning error: %v", t.ID, err))
			e.settleIfPlanningStopped(ctx, t)
		case met:
			slog.Info(fmt.Sprintf("[planner] task %s judged all goals met: %q", t.ID, reason))
			// All goals met → persist the task state as done (the frontend DTO shows this terminal state first).
			if err := e.m.SetTaskStatus(t.ID, "done"); err != nil {
				slog.Info(fmt.Sprintf("[planner] task %s failed to persist completion: %v", t.ID, err))
			}
			// Task judged complete → cancel the running workers at once: whatever their
			// in-flight intents produce no longer matters. The next worker-loop pass claims
			// nothing new at the terminal gate; the cancelled ones take the "task completed" branch below and end up stopped (not blocked).
			e.cancelExec(t.ID, agent.AbortGoalMet)
		default:
			slog.Info(fmt.Sprintf("[planner] task %s planning finished", t.ID))
			e.settleIfPlanningStopped(ctx, t)
		}
		// Record the post-round open-goal fingerprint for quiet-mode (#79):
		// goals opened or closed by this round change it, so a later edge can
		// tell "nothing changed" apart from "the plan input changed".
		if fp, err := t.Store.OpenGoalFingerprint(); err == nil {
			e.goalFP.Store(t.ID, fp)
		}
		if e.budgetBlocksPlan(t.ID) {
			t.Notify() // this round crossed the budget: settle on the next round, not at the next heartbeat
		}
		e.touch(t.ID)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge") // worker finish / finding / kill / resume / seed first round
		case <-t.starveNotify:
			runRound("starvation") // open == 0 while free worker lanes remain: plan immediately
		case tick := <-heartbeat.C:
			// Periodic safety net: deadlock fallback + wake up to supervise in-flight workers (steer/kill) + periodic recheck.
			if staleHeartbeat(tick, lastRoundEnd) {
				break // fired during a round that has just planned: wait for the next one
			}
			runRound("heartbeat")
		case <-recoveryC:
			runRound("recovery")
		}
		// Recovery follows a persisted deadline. Edge traffic cannot postpone
		// either it or the independent heartbeat indefinitely.
		armRecovery()
	}
}

// settleIfPlanningStopped notes when the planner has entered needs_attention
// and there are no runnable or running intents left. The task stays resumable:
// needs_attention is an operator pause, not a terminal failure.
func (e *Engine) settleIfPlanningStopped(ctx context.Context, t *Task) {
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || isTerminalStatus(e.m.TaskStatus(t.ID)) {
		return
	}
	state, err := t.Store.PlanningProgress(ctx)
	if err != nil || state.State != "needs_attention" {
		return
	}
	hasWork, err := t.Store.HasRunnableOrRunningIntent()
	if err != nil || hasWork {
		return
	}
	// needs_attention waits for an operator resume. Marking the task failed
	// makes that resume impossible, because failed is terminal.
	slog.Info(fmt.Sprintf("[engine] task %s planning needs_attention with no runnable intents (%s)", t.ID, state.Reason))
}

// staleHeartbeat reports whether a heartbeat tick fired before the last real
// planning round ended. time.Ticker keeps one tick for a slow receiver, so a
// round longer than the interval would otherwise be followed by a second
// round immediately. Rounds skipped by a guard (quiet mode, paused, no
// planner) do not move lastRoundEnd, so they never swallow a heartbeat.
func staleHeartbeat(tick, lastRoundEnd time.Time) bool {
	return !lastRoundEnd.IsZero() && tick.Before(lastRoundEnd)
}

// claimSweepLoop periodically returns this task's expired intent claims (no
// heartbeat within db.IntentClaimTTL: the claiming worker crashed or its process
// is gone) to the frontier, where the worker loops re-claim them. The startup
// reset alone would miss a claim that was still live when this process started.
func (e *Engine) claimSweepLoop(ctx context.Context, t *Task) {
	ticker := time.NewTicker(db.IntentClaimHeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		n, err := t.Store.ResetRunningIntents()
		e.decInflight(t.ID)
		if err != nil {
			slog.Info(fmt.Sprintf("[engine] task %s expired-claim sweep failed: %v", t.ID, err))
		} else if n > 0 {
			slog.Info(fmt.Sprintf("[engine] task %s returned %d expired intent claims to open", t.ID, n))
		}
	}
}

// startClaimHeartbeat renews an intent claim every interval while its worker is
// busy. A heartbeat rejected with db.ErrIntentClaimLost means the claim expired
// and another worker took the intent over: the run is cancelled with
// AbortWorkClaimLost so the stale worker stops. Any other store error is logged
// and retried on the next tick; the claim survives until db.IntentClaimTTL
// passes without a heartbeat. stop blocks until the heartbeat has ended.
func startClaimHeartbeat(store *db.ExplorationStore, interval time.Duration, label string, intentID int64, token string, cancel context.CancelCauseFunc) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-quit:
				return
			case <-ticker.C:
			}
			err := store.HeartbeatIntentClaim(intentID, token)
			if errors.Is(err, db.ErrIntentClaimLost) {
				slog.Info(fmt.Sprintf("[worker %s] intent #%d heartbeat rejected, cancelling this run: %v", label, intentID, err))
				cancel(agent.AbortWorkClaimLost)
				return
			}
			if err != nil {
				slog.Info(fmt.Sprintf("[worker %s] intent #%d heartbeat failed, retrying: %v", label, intentID, err))
			}
		}
	}()
	return func() { close(quit); <-done }
}

// reviveBlockedLoop periodically requeues this task's blocked worker_error intents
// back to 'open' so a worker re-claims them from the saved transcript, instead of
// leaving them stalled until a planner round re-opens them. Each revive is backed
// off by minReviveBlockedAfter (no churn while a run is still settling) and capped
// at reviveAttemptsCap per intent; an exhausted cap leaves the intent for the
// planner. llm_quota blocks are never revived: retrying quota is the planner's call.
func (e *Engine) reviveBlockedLoop(ctx context.Context, t *Task) {
	ticker := time.NewTicker(reviveBlockedEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || isTerminalStatus(e.m.TaskStatus(t.ID)) {
			continue
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		ids, err := t.Store.ReviveBlockedIntents(minReviveBlockedAfter, reviveAttemptsCap)
		e.decInflight(t.ID)
		if err != nil {
			slog.Info(fmt.Sprintf("[engine] task %s blocked-intent revive failed: %v", t.ID, err))
			continue
		}
		if len(ids) == 0 {
			continue
		}
		slog.Info(fmt.Sprintf("[engine] task %s revived %d blocked worker_error intent(s) %v", t.ID, len(ids), ids))
		t.NotifyWorkers()
		t.Notify()
	}
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string) {
	mode := e.taskExecutionMode(t)
	idle := func(def time.Duration) time.Duration {
		if fastCTF(mode) && def > fastCTFWorkerIdleSleep {
			return fastCTFWorkerIdleSleep
		}
		return def
	}
	var worker *agent.Worker
	var workerChecked time.Time
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		// Resolve the worker lazily and cache it briefly: snapshotFor hits DB for
		// agent bindings, and a busy loop claiming back-to-back intents would
		// otherwise re-resolve on every iteration.
		if worker == nil || time.Since(workerChecked) >= workerResolveTTL {
			_, worker = e.snapshotFor(t)
			workerChecked = time.Now()
		}
		if worker == nil {
			if sleepCtx(ctx, idle(1500*time.Millisecond)) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, idle(1000*time.Millisecond)) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, idle(1000*time.Millisecond)) {
				return
			}
			continue // task timeout settlement in progress: claim no new intents (running ones settle themselves; the coordinator waits for them to drain)
		}
		if e.budgetBlocksClaim(t.ID) {
			if sleepCtx(ctx, idle(1000*time.Millisecond)) {
				return
			}
			continue // run budget below one worker's estimate: dispatch no new worker (the planner loop settles the task)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, idle(1000*time.Millisecond)) {
				return
			}
			continue // task already terminal (done/failed/timeout): stop claiming leftover intents; do not churn the frontier after completion
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed && waitWork(ctx, t.workNotify, idle(500*time.Millisecond)) {
			return
		}
	}
}

// workerResolveTTL bounds how long a worker loop caches its resolved agent pair
// before re-checking provider availability.
const workerResolveTTL = 2 * time.Second

// waitWork sleeps up to d or returns early when new work is signaled. Returns
// true when the context is done.
func waitWork(ctx context.Context, notify <-chan struct{}, d time.Duration) (done bool) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-notify:
		return false
	case <-timer.C:
		return false
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent, token := e.claimNext(t, name)
	if intent == nil {
		return false
	}
	slog.Info(fmt.Sprintf("[worker %s] task %s claimed intent #%d", name, t.ID, intent.ID))
	e.wakePlannerIfStarved(t)
	return e.runIntent(ctx, t, name, worker, intent, token, "", "")
}

// wakePlannerIfStarved triggers an immediate planning wake when the frontier has
// no claimable open intents left and active workers are below concurrency.
func (e *Engine) wakePlannerIfStarved(t *Task) {
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || isTerminalStatus(e.m.TaskStatus(t.ID)) {
		return
	}
	workers := e.m.Workers()
	if workers <= 0 {
		return
	}
	open, err := t.Store.CountReadyIntents()
	if err != nil {
		return
	}
	running, err := t.Store.CountRunningIntents()
	if err != nil {
		return
	}
	minOpen := 1
	if spare := workers - running; spare > minOpen {
		minOpen = spare
	}
	if open < minOpen && running > 0 && running < workers {
		t.NotifyStarvation()
	}
}

// intentWorkContext resolves the cached per-task exec context and returns a
// per-intent child context with the rotated LLM profile pin attached (#85,
// #376). Attaching the pin after execContextFor ensures a cached e.execCtx
// does not drop it; attaching it after the paused/deleting check ensures a
// rolled-back claim never advances the rotation counter.
func (e *Engine) intentWorkContext(ctx context.Context, t *Task) (ectx, workCtx context.Context, workCancel context.CancelCauseFunc, ok bool) {
	ectx = e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; carries the task deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		return ectx, nil, nil, false
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel = context.WithCancelCause(ectx)
	// Per-intent LLM rotation (#85): each claimed worker intent runs on the
	// next chain head. The pin travels through the run context into the
	// provider resolver; non-worker roles and failover keep the active head.
	if head, pinned := t.nextRotatedProfile(); pinned {
		workCtx = withLLMProfilePin(workCtx, head)
	}
	return ectx, workCtx, workCancel, true
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
// token is the unclaim token of the caller's claim: a heartbeat renews the claim
// while the worker is busy, and every intent state write below is fenced on it,
// so a worker whose claim was taken over cannot overwrite the new claimer.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, token, requestID, message string) bool {
	hasChatMessage := message != ""
	e.stampFirstRun(t) // first real execution → stamp first_run_at + compute the deadline (only for tasks with a timeout)
	e.touch(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx, workCtx, workCancel, ok := e.intentWorkContext(ctx, t)
	if !ok {
		if err := t.Store.SettleIntentClaim(intent.ID, token, "open"); err != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d claim rollback failed: %v", name, t.ID, intent.ID, err))
		}
		return true
	}
	e.registerWork(intent.ID, workCancel)
	// Hard wall-clock backstop: the harness MaxDuration only settles at turn
	// boundaries and a single tool/LLM call could otherwise hold this worker slot
	// forever. The grace window lets the normal wrap-up settlement finish.
	if budget := worker.RunTimeout(); budget > 0 {
		hardCtx, cancelHard := context.WithTimeout(workCtx, budget+workerHardDeadlineGrace)
		defer cancelHard()
		workCtx = hardCtx
	}
	stopHeartbeat := startClaimHeartbeat(t.Store, db.IntentClaimHeartbeatInterval, name, intent.ID, token, workCancel)
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	mode := e.taskExecutionMode(t)
	workCtx = db.WithTaskExecutionMode(workCtx, &mode)
	workCtx = agent.AttachJEPAFromEnv(workCtx)
	workCtx = intercept.WithTargetScope(workCtx, t.targetScope(targetWaitFor(mode, intercept.DefaultTargetWaitBound)))
	workCtx = e.withTaskSandbox(workCtx, t.ID)
	if sg := e.statefulGuardForTask(); sg != nil {
		workCtx = intercept.WithStatefulGuard(workCtx, sg)
		workCtx = intercept.WithStatefulActor(workCtx, t.ID, iid)
		defer sg.ReleaseIntent(t.ID, iid)
	}
	// Run budget (off by default): meter this run's calls; its effective budget is
	// min(intent budget, task remaining above the wrap-up reserve).
	workCtx, meter := e.budgetIntent(workCtx, t.ID)
	if intent.Origin == "seed" {
		var seedOnce sync.Once
		workCtx = agent.WithSeedWriteNotify(workCtx, func() {
			seedOnce.Do(func() {
				t.Notify()
			})
		})
		if capDur := agent.SeedIntentBudget(t.TimeoutSeconds, worker.RunTimeout()); capDur > 0 {
			workCtx = agent.WithSeedBudgetCap(workCtx, capDur)
		}
	}
	// The idle-turn counter sits outside the model_error rerun loop: the cap is a
	// per-intent total, and one rerun round must not reset it back to zero.
	workCtx = agent.WithIdleTurnLimit(workCtx, e.emptyTurnNudgeLimit())
	hooks := agent.WrapIdleTurnHooks(steerHooks{
		inner:  t.Guard.Hooks(),
		drain:  func() (string, bool) { return e.drainSteer(iid) },
		budget: meter,
	}, e.emptyTurnNudgeLimit(), label)
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var finalText, stopReason string
	var err error
	if hasChatMessage {
		reason, wrote, finalText, stopReason, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
	} else {
		reason, wrote, finalText, stopReason, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
	}
	e.EndLLMCall(t.ID)
	// model_error finish → a few extra reruns (retry after backoff). Retry only while
	// the intent still belongs to this work and the task is not paused/killed/cancelled
	// [and has not entered settlement]; otherwise yield to the matching branch (no retries during settlement, so backoff does not eat into other workers' graceful-settlement window).
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	if fastCTF(mode) && (retryBackoff <= 0 || retryBackoff > fastCTFRetryBackoff) {
		retryBackoff = fastCTFRetryBackoff
	}
	for attempt := 1; attempt <= maxRetries &&
		retryableWorkerModelError(reason, err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID) &&
		retryRunRemainOK(workCtx, retryBackoff); attempt++ {
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d finished with model_error, retrying after %v (%d/%d)",
			name, t.ID, intent.ID, retryBackoff, attempt, maxRetries))
		if sleepCtx(workCtx, retryBackoff) {
			break // cancelled during backoff (kill/pause) → handled by the branches below
		}
		e.BeginLLMCall(t.ID)
		if hasChatMessage {
			reason, wrote, finalText, stopReason, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
		} else {
			reason, wrote, finalText, stopReason, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
		}
		e.EndLLMCall(t.ID)
	}
	// Stalled-context recovery: reset the intent's persisted conversation
	// (transcript + noa state) and rerun from an empty session when the previous
	// run's context made the refusal/empty completion certain to repeat.
	for attempt := 1; attempt <= stalledSessionRetries &&
		stalledSessionReason(reason, err, finalText, stopReason, wrote) != "" &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d resetting the intent session and retrying (%d/%d): %s",
			name, t.ID, intent.ID, attempt, stalledSessionRetries, stalledSessionReason(reason, err, finalText, stopReason, wrote)))
		if rerr := worker.CheckpointAndResetIntentSession(workCtx, e.m.pg, t.Store.ID(), intent.ID); rerr != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d failed to reset the intent session: %v", name, t.ID, intent.ID, rerr))
			break
		}
		e.BeginLLMCall(t.ID)
		if hasChatMessage {
			reason, wrote, finalText, stopReason, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
		} else {
			reason, wrote, finalText, stopReason, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
		}
		e.EndLLMCall(t.ID)
	}
	stopHeartbeat() // no longer busy: the state writes below follow within the just-renewed claim
	if meter != nil {
		meter.Finish() // feeds the per-worker cost estimate
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser), errors.Is(workCause, agent.AbortOperatorHandoff):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" {
		controlErr = t.Store.SettleIntentClaim(intent.ID, token, "paused")
		if controlErr != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d failed to persist the paused state: %v", name, t.ID, intent.ID, controlErr))
			return true
		}
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d paused", name, t.ID, intent.ID))
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = t.Store.SettleIntentClaim(intent.ID, token, "paused")
		if controlErr != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d failed to persist the cancel barrier: %v", name, t.ID, intent.ID, controlErr))
			return true
		}
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d stopped, waiting for cancel cleanup", name, t.ID, intent.ID))
		e.touch(t.ID)
		return true
	}
	// The heartbeat was rejected: the claim expired and another worker took the
	// intent over. This run's result is void and the intent state is not ours to
	// write (the fence would reject every write below).
	if errors.Is(workCause, agent.AbortWorkClaimLost) {
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d claim lost to another worker, result discarded", name, t.ID, intent.ID))
		return true
	}
	// Hard wall-clock backstop fired: treat it like the timeout budget rather
	// than a planner kill so the intent settles (exhausted) and the planner
	// continues instead of mistaking it for a stopped direction.
	if errors.Is(workCause, context.DeadlineExceeded) && ectx.Err() == nil && err != nil {
		if err := t.Store.SettleIntentClaimDetailed(intent.ID, token, "exhausted", "", agent.ExhaustedTimeCap); err != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d failed to persist the hard-timeout state: %v", name, t.ID, intent.ID, err))
		}
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d ended by hard wall-clock timeout (exhausted)", name, t.ID, intent.ID))
		e.touch(t.ID)
		t.NotifyDone(intent.ID)
		return true
	}
	if errors.Is(err, agent.ErrSweepLoopDetected) || errors.Is(workCause, agent.ErrSweepLoopDetected) {
		workCancel(agent.AbortOperatorHandoff)
		e.emitSweepLoopOperatorHandoff(t, name, intent.ID)
		if perr := t.Store.SettleIntentClaim(intent.ID, token, "paused"); perr != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d failed to pause after sweep loop: %v", name, t.ID, intent.ID, perr))
		}
		e.touch(t.ID)
		t.Notify()
		return true
	}
	if errors.Is(err, agent.ErrPollLoopDetected) || errors.Is(workCause, agent.ErrPollLoopDetected) {
		workCancel(agent.AbortOperatorHandoff)
		e.emitPollLoopOperatorHandoff(t, name, intent.ID)
		if perr := t.Store.SettleIntentClaim(intent.ID, token, "paused"); perr != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d failed to pause after poll loop: %v", name, t.ID, intent.ID, perr))
		}
		e.touch(t.ID)
		return true
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := t.Store.SettleIntentClaim(intent.ID, token, "open"); err != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d task-pause rollback failed: %v", name, t.ID, intent.ID, err))
		}
		return true
	}
	// The hard-fallback cancel of task-timeout settlement (not pause, not kill) cancelled
	// this run → classify it as exhausted (settled), not mislabeled blocked. By then the worker has usually written its result back during the settlement phase.
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := t.Store.SettleIntentClaimDetailed(intent.ID, token, "exhausted", "", agent.ExhaustedTimeCap); err != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d failed to persist the timeout-settlement state: %v", name, t.ID, intent.ID, err))
		}
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d ended by task-timeout settlement (exhausted), wrote back %s", name, t.ID, intent.ID, wrote))
		e.touch(t.ID)
		return true
	}
	// Task judged complete (done via the regular path) → cancelExec above cancelled this
	// run. The intent's result is meaningless now; mark it stopped (not blocked) and do not pollute the intent states of a completed task.
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := t.Store.SettleIntentClaim(intent.ID, token, "stopped"); err != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d failed to persist the terminal stop: %v", name, t.ID, intent.ID, err))
		}
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d cancelled because the task completed (stopped)", name, t.ID, intent.ID))
		e.touch(t.ID)
		return true
	}
	// Process shutdown cancels the task context. Leave the claim running: AbortShutdown
	// says restart resets leftover running intents to open. Settling done or blocked
	// here would make that reset miss the intent, so the task would resume without it.
	if ectx.Err() != nil && errors.Is(context.Cause(ectx), agent.AbortShutdown) {
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d shutdown: leaving the claim running", name, t.ID, intent.ID))
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if err := t.Store.SettleIntentClaim(intent.ID, token, "stopped"); err != nil {
			slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d failed to persist the planner stop: %v", name, t.ID, intent.ID, err))
		}
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d killed (stopped)", name, t.ID, intent.ID))
		e.touch(t.ID)
		t.Notify()
		return true
	}
	if err != nil {
		slog.Info(fmt.Sprintf("[worker %s] intent %d: %v", name, intent.ID, err))
	}
	// Terminal routing: hitting the turn cap is not completion. max_turns → exhausted
	// (so the planner knows this direction was tried but not truly finished and needs a different angle, instead of skipping it forever as covered); error → blocked; normal → done.
	state := "done"
	switch {
	case err != nil:
		state = "blocked"
	case reason == harness.ReasonMaxTurns:
		state = "exhausted"
		slog.Info(fmt.Sprintf("[worker %s] intent %d hit the turn cap (exhausted), wrote back %s", name, intent.ID, wrote))
	case reason == harness.ReasonTimeout:
		state = "exhausted"
		slog.Info(fmt.Sprintf("[worker %s] intent %d ran out of time (exhausted), wrote back %s after settling", name, intent.ID, wrote))
	case err == nil && agent.IdleIncomplete(reason, finalText, stopReason, wrote):
		state = "exhausted"
		slog.Info(fmt.Sprintf("[worker %s] intent %d ended on an idle turn with nothing written back (exhausted)", name, intent.ID))
	}
	var stateErr error
	exhaustedReason := agent.ExhaustedReason(reason, err)
	if state == "exhausted" && exhaustedReason == "" && agent.IdleIncomplete(reason, finalText, stopReason, wrote) {
		exhaustedReason = agent.ExhaustedIdleTurn
	}
	if state == "blocked" && isTaskLLMChainExhausted(err) {
		stateErr = t.Store.SettleIntentClaimDetailed(intent.ID, token, "blocked", db.IntentBlockedLLMQuota, exhaustedReason)
	} else {
		stateErr = t.Store.SettleIntentClaimDetailed(intent.ID, token, state, "", exhaustedReason)
	}
	if stateErr != nil {
		slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d failed to persist terminal state %s: %v", name, t.ID, intent.ID, state, stateErr))
		if errors.Is(stateErr, db.ErrIntentClaimLost) {
			return true // taken over: the intent is not finished, its new claimer reports the result
		}
	}
	slog.Info(fmt.Sprintf("[worker %s] task %s intent #%d finished: %s (wrote back %s)", name, t.ID, intent.ID, state, wrote))
	agent.HarvestIntentMemory(context.Background(), t.Store, e.m.assets, e.m.pg, agent.IntentHarvestInput{
		TaskID: wTaskID, ExplorationID: t.Store.ID(), IntentID: intent.ID, WorkerName: name,
		IntentSummary: agent.IntentSummaryOf(intent), State: state, Wrote: wrote,
	})
	e.touch(t.ID)
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	return true
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is not accepting work")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return fmt.Errorf("worker not ready yet")
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	token, err := t.Store.ClaimPausedIntentToken(intentID)
	if err != nil {
		return err
	}
	if token == "" {
		return fmt.Errorf("%w: intent is no longer in the paused state", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, token, requestID, agentMessage)
	}()
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

func (e *Engine) claimNext(t *Task, name string) (*db.Node, string) {
	if e.yieldClaimToFairerTask(t) {
		return nil, ""
	}
	intent, token, err := t.Store.ClaimNextReadyIntent(name)
	if err != nil {
		slog.Info(fmt.Sprintf("[worker %s] task %s claim failed: %v", name, t.ID, err))
		return nil, ""
	}
	return intent, token
}

// yieldClaimToFairerTask skips this claim when another started task has ready
// intents and fewer running workers, then wakes that task's idle workers.
func (e *Engine) yieldClaimToFairerTask(t *Task) bool {
	if e == nil || e.m == nil || t == nil || t.Store == nil {
		return false
	}
	selfReady, err := t.Store.CountReadyIntents()
	if err != nil || selfReady <= 0 {
		return false
	}
	selfRunning, err := t.Store.CountRunningIntents()
	if err != nil {
		return false
	}
	self := claimLoad{ID: t.ID, Running: selfRunning, Ready: selfReady}
	var others []claimLoad
	var wake []*Task
	for _, other := range e.m.List() {
		if other == nil || other.ID == t.ID || other.Store == nil {
			continue
		}
		if !e.Started(other.ID) || e.IsPaused(other.ID) || e.IsDeleting(other.ID) || e.isSettling(other.ID) {
			continue
		}
		if isTerminalStatus(e.m.TaskStatus(other.ID)) {
			continue
		}
		ready, err := other.Store.CountReadyIntents()
		if err != nil || ready <= 0 {
			continue
		}
		running, err := other.Store.CountRunningIntents()
		if err != nil {
			continue
		}
		others = append(others, claimLoad{ID: other.ID, Running: running, Ready: ready})
		if running < selfRunning {
			wake = append(wake, other)
		}
	}
	if !shouldYieldClaim(self, others) {
		return false
	}
	for _, other := range wake {
		other.NotifyWorkers()
	}
	return true
}

func (e *Engine) statefulGuardForTask() *intercept.StatefulTargetGuard {
	if e == nil || !intercept.StatefulGuardEnabled() {
		return nil
	}
	e.statefulGuardOnce.Do(func() {
		e.statefulGuard = intercept.NewStatefulTargetGuard()
	})
	return e.statefulGuard
}

// taskExecutionMode reads the task's persisted execution mode. Missing rows,
// tables or stores read as the standard zero mode (default behavior).
func (e *Engine) taskExecutionMode(t *Task) db.TaskExecutionMode {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil {
		return db.TaskExecutionMode{}
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return db.TaskExecutionMode{}
	}
	rec, err := e.m.pg.GetTaskExecutionMode(taskID)
	if err != nil || rec == nil {
		return db.TaskExecutionMode{}
	}
	return *rec
}

// fastCTF compresses waiting between steps while scope, target gates and
// audit logging remain unchanged.
func fastCTF(mode db.TaskExecutionMode) bool {
	return mode.Mode == db.TaskModeFastCTF || mode.Options.IsFastCTF()
}

// targetWaitFor shortens the target-gate wait bound under fast_ctf.
func targetWaitFor(mode db.TaskExecutionMode, def time.Duration) time.Duration {
	if fastCTF(mode) && def > fastCTFTargetWait {
		return fastCTFTargetWait
	}
	return def
}

// workerHardDeadlineGrace is added to a worker's configured run budget before
// the engine's hard wall-clock context deadline fires, giving the SDK's normal
// wrap-up settlement room to finish.
const workerHardDeadlineGrace = 5 * time.Minute

const (
	fastCTFWorkerIdleSleep = 100 * time.Millisecond
	fastCTFPlannerDebounce = 100 * time.Millisecond
	fastCTFTargetWait      = 10 * time.Second
	fastCTFRetryBackoff    = 250 * time.Millisecond
)

func (e *Engine) emitPollLoopOperatorHandoff(t *Task, workerName string, intentID int64) {
	q := "Repeated identical read-only polls detected (target state appears unchanged or waiting for an external reset). Please reset/restart the instance and reply with the new base URL or instructions to continue."
	text := "OPERATOR INPUT REQUESTED: " + q + " (this intent is pausing; reply here to resume it with your answer)"
	act := askOperatorActivity(text, nil, targetDerivedHosts(q, goalTargets(t.Goal)))
	act.NodeID = &intentID
	act.Worker = workerName
	act.IsError = false
	if blob, merr := json.Marshal(map[string]any{"operator_prompt": map[string]any{"question": q}}); merr == nil {
		act.Metadata = blob
	}
	e.emitActivity(t, act)
	e.emitActivity(t, db.Activity{
		NodeID:  &intentID,
		Worker:  workerName,
		Kind:    "result",
		IsError: false,
		Summary: "(paused for operator input: " + agent.AbortOperatorHandoff.Short + "; waiting for operator reply)",
		Detail:  agent.AbortOperatorHandoff.Text,
	})
}

func (e *Engine) emitSweepLoopOperatorHandoff(t *Task, workerName string, intentID int64) {
	q := "Value sweep loop detected: repeated probes returned identical HTTP responses across different inputs and a gate_constant fact was recorded. Please verify target state or supply new credentials/instructions, or let the planner switch hypothesis class."
	text := "OPERATOR INPUT REQUESTED: " + q + " (this intent is pausing; reply here to resume it with your answer)"
	act := askOperatorActivity(text, nil, targetDerivedHosts(q, goalTargets(t.Goal)))
	act.NodeID = &intentID
	act.Worker = workerName
	act.IsError = false
	if blob, merr := json.Marshal(map[string]any{"operator_prompt": map[string]any{"question": q}}); merr == nil {
		act.Metadata = blob
	}
	e.emitActivity(t, act)
	e.emitActivity(t, db.Activity{
		NodeID:  &intentID,
		Worker:  workerName,
		Kind:    "result",
		IsError: false,
		Summary: "(paused for operator input: " + agent.AbortOperatorHandoff.Short + "; gate_constant recorded — awaiting planner/operator pivot)",
		Detail:  agent.AbortOperatorHandoff.Text,
	})
}
