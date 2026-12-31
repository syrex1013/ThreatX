package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/syrex1013/ThreatX/agent"
	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/llmpool"
	"github.com/syrex1013/ThreatX/llmrec"
)

type taskAgentBundle struct {
	runtime        *taskLLMRuntime // goal decomposition runtime
	plannerRuntime *taskLLMRuntime
	workerRuntime  *taskLLMRuntime
	mainRuntime    *taskLLMRuntime
	pl             *agent.Planner
	wk             *agent.Worker
	main           *agent.MainAgent
}

type llmAuditProfile struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
	Model  string `json:"model"`
}

type llmTransitionAudit struct {
	Mode     string           `json:"mode"` // automatic | manual | exhausted
	Reason   string           `json:"reason"`
	Previous *llmAuditProfile `json:"previous,omitempty"`
	Next     *llmAuditProfile `json:"next,omitempty"`
}

type llmActivityMetadata struct {
	LLMTransition llmTransitionAudit  `json:"llm_transition"`
	LLMError      *agent.LLMErrorInfo `json:"llm_error,omitempty"`
}

type taskLLMRuntime struct {
	s        *Server
	taskID   string
	agentKey string
}

type taskLLMError struct {
	taskID         string
	chainExhausted bool
	cause          error
}

func (e *taskLLMError) Error() string {
	if e.chainExhausted {
		return fmt.Sprintf("task %s LLM profile chain exhausted: %v", e.taskID, e.cause)
	}
	return e.cause.Error()
}

func (e *taskLLMError) Unwrap() error { return e.cause }

func isTaskLLMRuntimeError(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target)
}

func isTaskLLMChainExhausted(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target) && target.chainExhausted
}

// isQuotaError detects billing/plan quota failures that must not burn same-provider
// retries. Covers Modal plan-credits 429s and Gemini "exceeded your current quota"
// 429s so the existing quota-exhaust path can fail over to the next profile.
// Ordinary rate-limit 429s and connect/5xx stay outside this classifier.
func isQuotaError(err error) bool {
	if err == nil {
		return false
	}
	if agent.IsQuotaExhaustedMessage(err.Error()) {
		return true
	}
	s := strings.ToLower(err.Error())
	// Auth (401/403) and provider-side 5xx failures never rotate providers, even
	// when the body echoes a billing/quota phrase (mirrors IsQuotaExhaustedMessage).
	if agent.IsNonFailoverHTTPStatus(s) {
		return false
	}
	for _, marker := range []string{
		"plan credits",
		"payment method",
		"spend limit",
		"exceeded your current quota",
		"insufficient balance",
		"insufficient_balance",
		"all targets skipped",
		"all_targets_skipped",
		"five hour limit reached",
		"five_hour_limit_reached",
		"weekly allowance",
		"payment required",
		"account overdrawn",
		"credit limit",
		"no active plan",
		"insufficient_quota",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	// "quota" combined with 429/status — billing-style HTTP quota errors only.
	if strings.Contains(s, "quota") && strings.Contains(s, "429") {
		if strings.Contains(s, "rate limit") || strings.Contains(s, "rate_limit") ||
			strings.Contains(s, "quota metric") || strings.Contains(s, "per minute") ||
			strings.Contains(s, "per second") || strings.Contains(s, "tpm") ||
			strings.Contains(s, "rpm") || strings.Contains(s, "too many requests") {
			return false
		}
		return true
	}
	// 402 Payment Required means no point retrying.
	if strings.Contains(s, "402") || strings.Contains(s, "payment required") {
		return true
	}
	// A long retry_after (>10s) indicates a billing/account lockout, not a
	// transient rate limit worth burning the same-provider retry budget on.
	if retryAfterSeconds(s) > 10 {
		return true
	}
	return false
}

// llmStatusCodeOf extracts the first HTTP-ish status code mentioned in an error
// string ("status 429", `"code": 429`), 0 when absent.
func llmStatusCodeOf(s string) int {
	i := strings.Index(s, "status")
	if i < 0 {
		i = strings.Index(s, "http")
	}
	if i < 0 {
		return 0
	}
	rest := s[i:]
	end := 0
	for end < len(rest) && !(rest[end] >= '0' && rest[end] <= '9') {
		end++
		if end > 24 {
			return 0
		}
	}
	if end+3 > len(rest) {
		return 0
	}
	n, err := strconv.Atoi(rest[end : end+3])
	if err != nil {
		return 0
	}
	return n
}

// retryAfterSeconds extracts the first numeric retry_after / retry-after value
// from an error string (0 when absent or non-numeric).
func retryAfterSeconds(s string) int {
	for _, key := range []string{"retry_after", "retry-after"} {
		i := strings.Index(s, key)
		if i < 0 {
			continue
		}
		rest := s[i+len(key):]
		rest = strings.TrimLeft(rest, " :=\"'")
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if end > 0 {
			if n, err := strconv.Atoi(rest[:end]); err == nil {
				return n
			}
		}
	}
	return 0
}

// isQuotaExhaustedError is intentionally strict. A generic 429, auth error,
// network failure, or 5xx does not rotate providers; the response must explicitly
// identify quota, credits, billing balance, or payment exhaustion.
func isQuotaExhaustedError(err error) bool {
	return isQuotaError(err)
}

// Consecutive-failure escalation (ouroboros cost-tier take, #99): quota
// exhaustion already advances the chain, but a profile that keeps failing with
// plain runtime errors (bad key, persistent 5xx, broken model output) would
// otherwise burn the whole same-provider retry budget on every call. After
// llmFailStreakThreshold consecutive failed calls on the same chain profile
// the chain advances exactly like a quota exhaust, carrying the true reason.
// Deliberately escalation-only: no auto-downgrade (a mid-task model swap-down
// risks behavior drift and flapping; the operator can reset the chain).
const llmFailStreakThreshold = 3

var llmFailStreaks = struct {
	sync.Mutex
	m map[string]int
}{m: map[string]int{}}

func llmFailKey(taskID string, profileID int64) string {
	return taskID + ":" + strconv.FormatInt(profileID, 10)
}

// noteLLMCallFailure records one failed call on (task, profile) and reports
// whether the escalation threshold was just reached. The streak resets when it
// fires and on every success, so the counter tracks consecutive failures only.
func noteLLMCallFailure(taskID string, profileID int64) bool {
	llmFailStreaks.Lock()
	defer llmFailStreaks.Unlock()
	k := llmFailKey(taskID, profileID)
	llmFailStreaks.m[k]++
	if llmFailStreaks.m[k] >= llmFailStreakThreshold {
		delete(llmFailStreaks.m, k) // armed and consumed — next failure starts a fresh streak
		return true
	}
	return false
}

// resetLLMFailStreaksForTest clears every streak; test isolation only (the
// escalation counter is package-global in-memory state).
func resetLLMFailStreaksForTest() {
	llmFailStreaks.Lock()
	llmFailStreaks.m = map[string]int{}
	llmFailStreaks.Unlock()
}

func resetLLMFailStreak(taskID string, profileID int64) {
	llmFailStreaks.Lock()
	defer llmFailStreaks.Unlock()
	delete(llmFailStreaks.m, llmFailKey(taskID, profileID))
}

type taskLLMSelection struct {
	task      *Task
	profileID int64
	// healthProfileID is the llm_profiles row whose breaker state the calls on
	// this selection update. It equals profileID on the task-chain path; a bound
	// agent or the global provider carries its own id here while profileID stays
	// 0 (no chain semantics). 0 means "do not report": either there is no
	// profile (environment-only configuration) or the provider is already the
	// failover Pool, which updates the registry itself.
	healthProfileID int64
	revision        int64
	provider        llm.Provider
	// retry holds the retry parameters resolved for the profile selected this time (profile override → global policy → built-in default).
	// Same-provider safe-window retries follow it, so switching profiles switches the retry cadence.
	retry agent.RetryConfig
	// model/providerName/infoProfileID describe the resolved profile for the
	// structured llm_error payload attached to surfaced provider errors.
	// infoProfileID is the llm_profiles row behind this selection (0 for an
	// environment-only configuration); profileID stays chain-only.
	model         string
	providerName  string
	infoProfileID int64
}

// llmProfilePin carries a per-run chain-head override through the call stack
// (#85 per-intent rotation). The engine sets it when launching a worker run;
// resolution stays within the task's chain and never bypasses failover state.
type llmProfilePinKey struct{}

func withLLMProfilePin(ctx context.Context, profileID int64) context.Context {
	return context.WithValue(ctx, llmProfilePinKey{}, profileID)
}

func llmProfilePinFrom(ctx context.Context) (int64, bool) {
	if ctx == nil {
		return 0, false
	}
	id, ok := ctx.Value(llmProfilePinKey{}).(int64)
	return id, ok
}

type llmRequestSizeKey struct{}

func withLLMRequestSize(ctx context.Context, req llm.CompletionRequest) context.Context {
	return context.WithValue(ctx, llmRequestSizeKey{}, llmpool.EstimateTokens(req))
}

func llmRequestSizeFrom(ctx context.Context) int {
	if ctx == nil {
		return 0
	}
	n, _ := ctx.Value(llmRequestSizeKey{}).(int)
	return n
}

// spillTaskProfile picks a less-loaded ready chain profile when the selected
// one is overloaded, saturated by rate_per_minute, or cannot hold the request,
// while respecting context-window limits. Pinned selections stay pinned so
// per-intent rotation remains deterministic.
func (r *taskLLMRuntime) spillTaskProfile(ctx context.Context, pt *db.Task, selected int64) int64 {
	if r.s == nil || r.s.llmHealth == nil || pt == nil || selected == 0 || len(pt.ReadyLLMProfileIDs) <= 1 {
		return selected
	}
	if _, pinned := llmProfilePinFrom(ctx); pinned {
		return selected
	}
	est := llmRequestSizeFrom(ctx)
	type cand struct {
		id       int64
		inflight int
		ewma     time.Duration
	}
	var healthy []int64
	var overflow []cand
	seen := map[int64]bool{}
	consider := func(id int64) {
		if id == 0 || seen[id] {
			return
		}
		seen[id] = true
		if p, err := r.s.m.pg.ProfileByID(id); err == nil && p != nil && p.PoolExclude {
			return
		}
		if r.s.llmHealth.IsOpen(id) {
			return
		}
		cfg, ok := r.s.loadProfileConfig(id)
		if !ok {
			return
		}
		if est > 0 && cfg.ContextWindowTokens() > 0 && est > cfg.ContextWindowTokens() {
			return
		}
		load := r.s.llmHealth.Load(id, cfg.RatePerMinute)
		if !load.Overloaded && !load.RateLimited {
			healthy = append(healthy, id)
			return
		}
		overflow = append(overflow, cand{id: id, inflight: load.InFlight, ewma: load.EWMA})
	}
	consider(selected)
	for _, id := range pt.ReadyLLMProfileIDs {
		consider(id)
	}
	if len(healthy) > 0 {
		// Prefer the selected profile when it is healthy; otherwise the first
		// healthy ready chain member (the spill target).
		for _, id := range healthy {
			if id == selected {
				return selected
			}
		}
		return healthy[0]
	}
	if len(overflow) == 0 {
		return selected
	}
	sort.SliceStable(overflow, func(i, j int) bool {
		if overflow[i].inflight != overflow[j].inflight {
			return overflow[i].inflight < overflow[j].inflight
		}
		return overflow[i].ewma < overflow[j].ewma
	})
	return overflow[0].id
}

type taskLLMStreamHooks struct {
	current    func(context.Context) (taskLLMSelection, error)
	exhaust    func(taskLLMSelection, error) (db.TaskLLMTransition, error)
	transition func(taskLLMSelection, db.TaskLLMTransition, error)
	// recordHealth reports one physical provider attempt to the process-wide
	// breaker. It keeps /system/llm/ truthful for every selection whose provider
	// is not already the failover Pool (the chain, a bound agent, the global
	// profile). Optional: test literals leave it nil and the call sites skip it.
	recordHealth func(ctx context.Context, profileID int64, stream, committed bool, err error)
	// beginCall records in-flight/EWMA/rate pressure for a non-Pool profile and
	// returns the completion callback. Optional (nil = no load accounting).
	beginCall func(profileID int64) func()
	// profileName resolves an llm_profiles id to its display name for the
	// structured llm_error payload (failover_to / profile_name). Optional.
	profileName func(id int64) string
}

// healthIDFor returns the profile whose breaker state a call on this provider
// should update. It returns 0 when there is no profile, or when the provider is
// the failover Pool, which records every member attempt itself.
func healthIDFor(prov llm.Provider, profileID int64) int64 {
	if profileID == 0 {
		return 0
	}
	if _, pooled := prov.(*llmpool.Pool); pooled {
		return 0
	}
	return profileID
}

// currentFor resolves the provider this role runs on, by precedence:
// Agent binding → task LLM profile chain → global/environment configuration,
// honoring a per-run profile pin set by the engine for per-intent rotation (#85).
// Binding wins over the task chain: a role explicitly assigned a model keeps running
// on that model; only when the binding is missing or fails to build does it fall back
// to the task chain, and to the global configuration when the chain is empty.
// A pin is only a dispatch preference: the chain must still be in a ready state
// (an exhausted chain with no active head stays exhausted) and the pinned id must
// belong to the task's chain. The returned profile id is non-zero only on the
// task-chain path — streamTaskLLM uses it to decide whether a quota error should
// advance the task's failover state (binding/global paths leave the chain state
// untouched, preserving existing semantics).
func (r *taskLLMRuntime) currentFor(ctx context.Context) (taskLLMSelection, error) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return taskLLMSelection{}, err
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil {
		return taskLLMSelection{}, err
	}
	if pt == nil {
		return taskLLMSelection{}, fmt.Errorf("task %s not found", r.taskID)
	}
	r.s.syncTaskLLMState(pt)
	t, _ := r.s.m.Task(r.taskID)
	sel := taskLLMSelection{task: t, revision: pt.LLMChainRevision}
	if prov, cfg, id, ok := r.s.agentBindingProvider(r.agentKey); ok {
		sel.provider, sel.retry = prov, cfg.Retry
		sel.healthProfileID = healthIDFor(prov, id)
		sel.model, sel.providerName, sel.infoProfileID = cfg.Model, cfg.Provider(), id
		return sel, nil
	}
	if len(pt.LLMProfileIDs) > 0 {
		if pt.ActiveLLMProfileID == nil {
			return sel, &taskLLMError{taskID: r.taskID, chainExhausted: true, cause: errors.New("all selected profiles are quota exhausted")}
		}
		sel.profileID = r.s.effectiveTaskChainProfileID(pt)
		if sel.profileID == 0 {
			return sel, &taskLLMError{taskID: r.taskID, chainExhausted: true, cause: errors.New("no usable profile in task LLM chain (pool_exclude profiles are skipped)")}
		}
		if pin, ok := llmProfilePinFrom(ctx); ok && pin != sel.profileID {
			for _, id := range pt.ReadyLLMProfileIDs {
				if id == pin {
					sel.profileID = pin
					break
				}
			}
		} else {
			sel.profileID = r.spillTaskProfile(ctx, pt, sel.profileID)
		}
		prov, cfg, ok := r.s.providerForProfile(sel.profileID)
		if !ok {
			return sel, fmt.Errorf("LLM profile #%d is missing or invalid", sel.profileID)
		}
		sel.provider, sel.retry = prov, cfg.Retry
		sel.healthProfileID = sel.profileID // chain selections never go through the Pool
		sel.model, sel.providerName, sel.infoProfileID = cfg.Model, cfg.Provider(), sel.profileID
		return sel, nil
	}
	prov, cfg, id, ok := r.s.globalProviderWithProfile()
	if !ok {
		prov, cfg, id, ok = r.s.defaultProfileProvider()
	}
	if !ok {
		return sel, fmt.Errorf("task %s has no available fallback LLM provider: %w", r.taskID, agent.ErrGoalDecompositionNoProvider)
	}
	sel.provider, sel.retry = prov, cfg.Retry
	sel.healthProfileID = healthIDFor(prov, id)
	sel.model, sel.providerName, sel.infoProfileID = cfg.Model, cfg.Provider(), id
	return sel, nil
}

// activeCfg resolves the task's currently-active LLM config, mirroring current()'s
// source precedence (agent binding → active chain profile → global). Read-only and
// best-effort: ok=false when nothing resolves, leaving the per-setting fallback to
// the caller. If failover switches profiles, the change takes effect on the next
// agent run (a fresh Session is built per run in captureRun).
func (r *taskLLMRuntime) activeCfg() (agent.Config, bool) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return agent.Config{}, false
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return agent.Config{}, false
	}
	if _, cfg, _, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg, true
	}
	if len(pt.LLMProfileIDs) > 0 && pt.ActiveLLMProfileID != nil {
		if _, cfg, ok := r.s.providerForProfile(*pt.ActiveLLMProfileID); ok {
			return cfg, true
		}
	}
	if _, cfg, ok := r.s.globalProvider(); ok {
		return cfg, true
	}
	if _, cfg, _, ok := r.s.defaultProfileProvider(); ok {
		return cfg, true
	}
	return agent.Config{}, false
}

// nonStreaming reports whether the task's currently-active LLM source is set to
// non-streaming. Unresolvable → streaming (false), the safe default.
func (r *taskLLMRuntime) nonStreaming() bool {
	cfg, ok := r.activeCfg()
	return ok && !cfg.Stream
}

// maxTokens returns the currently-active source's per-reply output cap.
// Unresolvable → 0, i.e. send no cap, matching the pre-setting behaviour.
func (r *taskLLMRuntime) maxTokens() int {
	cfg, _ := r.activeCfg() // zero value 0 when no configuration resolves
	return cfg.MaxTokens
}

func parseTaskID(id string) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid task id %q", id)
	}
	return n, nil
}

// streamHooks builds the failover/exhaustion callbacks shared by Stream and
// Complete: how to read the current profile selection, how to mark it quota
// exhausted, how to emit a failover transition, and how to report breaker
// health for providers that are not the failover Pool.
func (r *taskLLMRuntime) streamHooks() taskLLMStreamHooks {
	return taskLLMStreamHooks{
		current: func(ctx context.Context) (taskLLMSelection, error) { return r.currentFor(ctx) },
		recordHealth: func(ctx context.Context, profileID int64, stream, committed bool, err error) {
			if profileID == 0 || r.s == nil || r.s.llmHealth == nil {
				return
			}
			if tripped, msg := r.s.llmHealth.RecordCall(ctx, profileID, stream, committed, err); tripped {
				// Same suppression rationale as MCP failures: a billing-dead
				// profile retrips on every call and would fill server_logs.
				if !breakerTripSuppressed(profileID, msg) {
					log.Printf("[task-llm] profile #%d breaker tripped: %s", profileID, msg)
				}
				recordProviderDegradeEvent(profileID, "breaker")
			}
		},
		exhaust: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			taskNum, _ := parseTaskID(r.taskID)
			transition, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevision(taskNum, selection.profileID, selection.revision, cause.Error())
			if err != nil {
				return transition, err
			}
			if pt, getErr := r.s.m.pg.GetTask(taskNum); getErr == nil && pt != nil {
				r.s.syncTaskLLMState(pt)
			}
			return transition, nil
		},
		transition: func(selection taskLLMSelection, transition db.TaskLLMTransition, cause error) {
			r.s.emitTaskLLMTransition(selection.task, transition, cause)
		},
		beginCall: func(profileID int64) func() {
			if profileID == 0 || r.s == nil || r.s.llmHealth == nil {
				return func() {}
			}
			return r.s.llmHealth.BeginCall(profileID)
		},
		profileName: func(id int64) string {
			if id <= 0 || r.s == nil {
				return ""
			}
			if p := r.s.llmAuditProfile(id); p != nil && p.Name != "" {
				return p.Name
			}
			return ""
		},
	}
}

// wrapTaskLLMError tags a surfaced provider error with the routing context of
// the selection that produced it (profile/model/provider + failover target), so
// the agent layer can attach a structured llm_error payload to the activity.
// next is the chain's next profile id when failover already advanced.
func wrapTaskLLMError(selection taskLLMSelection, hooks taskLLMStreamHooks, err error, next *int64) error {
	if err == nil {
		return nil
	}
	ctx := agent.LLMErrorContext{
		ProfileID:      selection.infoProfileID,
		ProfileName:    "",
		Provider:       selection.providerName,
		Model:          selection.model,
		ChainExhausted: isTaskLLMChainExhausted(err),
	}
	if selection.infoProfileID > 0 && hooks.profileName != nil {
		ctx.ProfileName = hooks.profileName(selection.infoProfileID)
	}
	if next != nil && *next > 0 && hooks.profileName != nil {
		ctx.FailoverTo = hooks.profileName(*next)
	}
	return agent.WithLLMErrorContext(err, ctx)
}

func (r *taskLLMRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return streamTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

// Complete is the non-streaming counterpart of Stream. A non-streaming call is
// atomic — it never delivers partial output — so every failure is safe to retry
// on the same provider or fail over to the next profile without risking
// duplicated model output or tool execution (the "committed" bookkeeping the
// streaming path needs is unnecessary here).
func (r *taskLLMRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return completeTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

func completeTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) (llm.Message, string, llm.Usage, error) {
	ctx = withLLMRequestSize(ctx, req)
	endWait := agent.BeginLLMWait(ctx)
	defer endWait()
	// total is the usage of the logical call: the sum of every physical attempt
	// (same-provider retries and profile failover). Each attempt is already billed
	// once by the recorder below; this sum only feeds the caller's accounting.
	var total llm.Usage
	for {
		selection, err := hooks.current(ctx)
		if err != nil {
			return llm.Message{}, "", total, err
		}
		var (
			msg     llm.Message
			sr      string
			usage   llm.Usage
			callErr error
		)
		// Same-provider safe-window retry: a non-streaming call either succeeds or
		// fails as a whole — no partially delivered output — so any transient failure can be retried verbatim.
		retries, backoffOf := sameProviderRetryPolicy(selection.retry)
		for attempt := 0; ; attempt++ {
			attemptCtx := ctx
			var cancelAttempt context.CancelFunc
			if llmRequestTimeout > 0 {
				attemptCtx, cancelAttempt = context.WithTimeout(ctx, llmRequestTimeout)
			}
			endCall := func() {}
			if hooks.beginCall != nil {
				endCall = hooks.beginCall(selection.healthProfileID)
			}
			msg, sr, usage, callErr = selection.provider.Complete(attemptCtx, req)
			endCall()
			timedOut := errors.Is(attemptCtx.Err(), context.DeadlineExceeded)
			if cancelAttempt != nil {
				cancelAttempt()
			}
			if callErr != nil && timedOut && ctx.Err() == nil {
				callErr = fmt.Errorf("llm request timed out after %s: %w", llmRequestTimeout, context.DeadlineExceeded)
			}
			total.Add(usage)
			if hooks.recordHealth != nil {
				hooks.recordHealth(ctx, selection.healthProfileID, false, false, callErr)
			}
			if callErr != nil && ctx.Err() == nil &&
				attempt < retries && isRetryableStreamError(callErr) {
				backoff := backoffOf(attempt)
				log.Printf("[task-llm] task %s non-streaming call failed, retrying on the same provider after %v (%d/%d): %v",
					taskID, backoff, attempt+1, retries, callErr)
				if sleepCtx(ctx, backoff) {
					return llm.Message{}, "", total, ctx.Err() // cancelled during backoff → stop
				}
				continue
			}
			break
		}
		if callErr == nil && agent.IsProviderBlockNotice(messageText(msg)) {
			// Some gateways deliver an account restriction or plan-window notice as
			// ordinary assistant text with HTTP 200. It is provider state, not a
			// model answer, so classify it as quota exhaust and fail over instead of
			// handing it back to the planner/worker as output.
			callErr = fmt.Errorf("provider notice (account/plan blocked): %s", strings.TrimSpace(messageText(msg)))
		}
		if callErr == nil {
			resetLLMFailStreak(taskID, selection.profileID)
			return msg, sr, total, nil
		}
		// Non-quota failures on a chain profile escalate after a consecutive
		// streak (#99): same advance path as quota exhaust, truthful reason.
		if selection.profileID != 0 && !isQuotaExhaustedError(callErr) && ctx.Err() == nil {
			if noteLLMCallFailure(taskID, selection.profileID) {
				cause := fmt.Errorf("profile #%d failed %d consecutive calls (last: %w)", selection.profileID, llmFailStreakThreshold, callErr)
				transition, markErr := hooks.exhaust(selection, cause)
				if markErr != nil {
					return llm.Message{}, "", total, wrapTaskLLMError(selection, hooks, fmt.Errorf("mark profile exhausted after %v: %w", callErr, markErr), nil)
				}
				if transition.Advanced && !transition.Stale && hooks.transition != nil {
					hooks.transition(selection, transition, callErr)
				}
				if !transition.Stale && transition.NextProfileID == nil {
					return llm.Message{}, "", total, wrapTaskLLMError(selection, hooks, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: callErr}, nil)
				}
				continue // replay the same logical request on the next profile
			}
			return llm.Message{}, "", total, wrapTaskLLMError(selection, hooks, callErr, nil)
		}
		// profileID=0: the explicit chain was cleared; non-quota error: pass through. Neither changes the task failover state.
		if selection.profileID == 0 || !isQuotaExhaustedError(callErr) {
			return llm.Message{}, "", total, wrapTaskLLMError(selection, hooks, callErr, nil)
		}
		transition, markErr := hooks.exhaust(selection, callErr)
		if markErr != nil {
			return llm.Message{}, "", total, wrapTaskLLMError(selection, hooks, fmt.Errorf("mark profile quota exhausted after %v: %w", callErr, markErr), nil)
		}
		if transition.Advanced && !transition.Stale && hooks.transition != nil {
			hooks.transition(selection, transition, callErr)
		}
		if !transition.Stale && transition.NextProfileID == nil {
			return llm.Message{}, "", total, wrapTaskLLMError(selection, hooks, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: callErr}, nil)
		}
		// No output has been delivered to the caller, so replaying the same logical request on the next profile is safe.
	}
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		ctx = withLLMRequestSize(ctx, req)
		endWait := agent.BeginLLMWait(ctx)
		defer endWait()
		for {
			selection, err := hooks.current(ctx)
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			committed := false
			var pending []llm.StreamEvent
			var streamErr error
			// The caller's llm.Accumulator sums usage across the whole logical call
			// (every attempt and profile): message_start is added, message_delta is
			// folded with MergeEcho. Folding one attempt's echo against the sum of
			// earlier attempts would lose input/cache tokens, so each attempt's echoes
			// are normalized here against that attempt alone and only the increment
			// is passed on, as a message_start. The recorder below already billed the
			// physical attempt; this only shapes what the caller adds up.
			var attemptUsage llm.Usage
			forward := func(event llm.StreamEvent) bool {
				switch event.Type {
				case llm.SEMessageStart:
					attemptUsage.Add(event.Usage)
				case llm.SEMessageDelta:
					next := attemptUsage
					next.MergeEcho(event.Usage)
					inc := llm.Usage{
						InputTokens:      next.InputTokens - attemptUsage.InputTokens,
						OutputTokens:     next.OutputTokens - attemptUsage.OutputTokens,
						CacheReadTokens:  next.CacheReadTokens - attemptUsage.CacheReadTokens,
						CacheWriteTokens: next.CacheWriteTokens - attemptUsage.CacheWriteTokens,
					}
					attemptUsage = next
					if inc != (llm.Usage{}) && !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: inc}, nil) {
						return false
					}
					event.Usage = llm.Usage{}
				}
				return yield(event, nil)
			}
			retries, backoffOf := sameProviderRetryPolicy(selection.retry)
			// Provider account/plan notices arrive as ordinary assistant text on a
			// 200 stream ("Your account is on hold…", "CommandCode Rate Limit
			// (5-Hour Window Reached)…"). Hold the leading text only while it can
			// still be one of those notices, so a blocked profile fails over before
			// any text commits, while normal output flushes on the first word that
			// rules the notices out.
			var noticeBuf strings.Builder
			flushBuffered := func() bool {
				for _, buffered := range pending {
					if !forward(buffered) {
						return false
					}
				}
				pending = nil
				if noticeBuf.Len() > 0 {
					text := noticeBuf.String()
					noticeBuf.Reset()
					if !forward(llm.StreamEvent{Type: llm.SETextDelta, Text: text}) {
						return false
					}
				}
				committed = true
				return true
			}
			// Same-provider safe-window retry: a transient failure before committed
			// (nothing delivered to the caller yet) can be replayed verbatim without
			// duplicating model output or tool executions. After committed, on ctx cancellation, or on deterministic/quota errors it breaks out to the original pass-through/failover logic below.
			for attempt := 0; ; attempt++ {
				committed = false
				pending = nil
				streamErr = nil
				attemptUsage = llm.Usage{}
				noticeBuf.Reset()
				attemptCtx, cancelAttempt := context.WithCancelCause(ctx)
				wd := startStreamIdleWatchdog(llmStreamIdleTimeout, cancelAttempt)
				var stallCause error
				stopAttempt := func() {
					wd.stop()
					cancelAttempt(nil)
					if c := context.Cause(attemptCtx); errors.Is(c, errLLMStreamStalled) {
						stallCause = c
					}
				}
				endCall := func() {}
				if hooks.beginCall != nil {
					endCall = hooks.beginCall(selection.healthProfileID)
				}
				for event, err := range selection.provider.Stream(attemptCtx, req) {
					wd.bump()
					if err != nil {
						streamErr = err
						break
					}
					if !committed {
						if event.Type == llm.SETextDelta && event.Text != "" {
							noticeBuf.WriteString(event.Text)
							if agent.IsProviderBlockNotice(noticeBuf.String()) {
								streamErr = fmt.Errorf("provider notice (account/plan blocked): %s", strings.TrimSpace(noticeBuf.String()))
								break
							}
							if agent.CouldBeProviderBlockNotice(noticeBuf.String()) {
								continue
							}
							if !flushBuffered() {
								stopAttempt()
								endCall()
								return
							}
							continue
						}
						if !streamEventCommitsOutput(event) {
							pending = append(pending, event)
							continue
						}
						if len(pending) > 0 || noticeBuf.Len() > 0 {
							if !flushBuffered() {
								stopAttempt()
								endCall()
								return
							}
						} else {
							committed = true
						}
						if !forward(event) {
							stopAttempt()
							endCall()
							return
						}
						continue
					}
					if !forward(event) {
						stopAttempt()
						endCall()
						return
					}
				}
				stopAttempt()
				endCall()
				// The idle watchdog cancels attemptCtx, so the stream surfaces it as a
				// bare context.Canceled. Replace that with the stall cause so the retry
				// log and the error classification name the real reason.
				if stallCause != nil && (streamErr == nil || errors.Is(streamErr, context.Canceled)) {
					streamErr = stallCause
				}
				if hooks.recordHealth != nil {
					hooks.recordHealth(ctx, selection.healthProfileID, true, committed, streamErr)
				}
				if streamErr != nil && !committed {
					// A failed uncommitted attempt delivers none of its events (they are
					// never replayed), but the usage it reported survives as one
					// message_start so the logical call still counts it.
					if u := pendingUsage(pending); u != (llm.Usage{}) && !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: u}, nil) {
						return
					}
					pending = nil
				}
				if streamErr != nil && !committed && ctx.Err() == nil &&
					attempt < retries && isRetryableStreamError(streamErr) {
					backoff := backoffOf(attempt)
					log.Printf("[task-llm] task %s pre-commit stream failure, retrying on the same provider after %v (%d/%d): %v",
						taskID, backoff, attempt+1, retries, streamErr)
					if sleepCtx(ctx, backoff) {
						yield(llm.StreamEvent{}, ctx.Err()) // cancelled during backoff → stop
						return
					}
					continue
				}
				break
			}
			if streamErr == nil {
				resetLLMFailStreak(taskID, selection.profileID)
				if len(pending) > 0 || noticeBuf.Len() > 0 {
					if !flushBuffered() {
						return
					}
				}
				return
			}
			// Non-quota failures on a chain profile escalate after a consecutive
			// streak (#99), mirroring completeTaskLLM. Escalation only applies to
			// uncommitted streams: once events reached the caller, replaying on a
			// new profile could duplicate delivered output, so the error surfaces.
			if selection.profileID != 0 && !committed && !isQuotaExhaustedError(streamErr) && ctx.Err() == nil {
				if noteLLMCallFailure(taskID, selection.profileID) {
					cause := fmt.Errorf("profile #%d failed %d consecutive calls (last: %w)", selection.profileID, llmFailStreakThreshold, streamErr)
					transition, markErr := hooks.exhaust(selection, cause)
					if markErr != nil {
						yield(llm.StreamEvent{}, wrapTaskLLMError(selection, hooks, fmt.Errorf("mark profile exhausted after %v: %w", streamErr, markErr), nil))
						return
					}
					if transition.Advanced && !transition.Stale && hooks.transition != nil {
						hooks.transition(selection, transition, streamErr)
					}
					if !transition.Stale && transition.NextProfileID == nil {
						yield(llm.StreamEvent{}, wrapTaskLLMError(selection, hooks, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: streamErr}, nil))
						return
					}
					continue // nothing delivered — safe to replay on the next profile
				}
			}
			// profileID=0 means the explicit chain was cleared while this stable task
			// bundle was still in use. Agent/global fallback errors follow the legacy
			// behavior and never mutate task failover state.
			if selection.profileID == 0 || !isQuotaExhaustedError(streamErr) {
				yield(llm.StreamEvent{}, wrapTaskLLMError(selection, hooks, streamErr, nil))
				return
			}
			transition, markErr := hooks.exhaust(selection, streamErr)
			if markErr != nil {
				cause := fmt.Errorf("mark profile quota exhausted after %v: %w", streamErr, markErr)
				if committed {
					// Output may already have driven tool execution. Report the persistence
					// failure, but classify it as router-handled so the worker does not
					// replay the entire intent and duplicate those side effects.
					yield(llm.StreamEvent{}, wrapTaskLLMError(selection, hooks, &taskLLMError{taskID: taskID, cause: cause}, nil))
				} else {
					yield(llm.StreamEvent{}, wrapTaskLLMError(selection, hooks, cause, nil))
				}
				return
			}
			if transition.Advanced && !transition.Stale && hooks.transition != nil {
				hooks.transition(selection, transition, streamErr)
			}
			if committed || (!transition.Stale && transition.NextProfileID == nil) {
				yield(llm.StreamEvent{}, wrapTaskLLMError(selection, hooks, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: streamErr}, transition.NextProfileID))
				return
			}
			// No event reached the caller, so replaying the same logical request on
			// the next profile cannot duplicate model output or tool execution.
		}
	}
}

// pendingUsage is the usage the buffered (uncommitted) events of one attempt
// reported. Only message_start can be buffered: message_delta commits.
func pendingUsage(pending []llm.StreamEvent) llm.Usage {
	var u llm.Usage
	for _, ev := range pending {
		if ev.Type == llm.SEMessageStart {
			u.Add(ev.Usage)
		}
	}
	return u
}

// messageText joins the text blocks of a completed assistant message.
func messageText(msg llm.Message) string {
	var b strings.Builder
	for _, block := range msg.Content {
		if block.Type != llm.BlockText || block.Text == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(block.Text)
	}
	return b.String()
}

// streamEventCommitsOutput reports whether delivering event makes the attempt
// unreplayable. Signed and redacted thinking and tool-use signatures are opaque
// output the model bound to this exact response, so they commit like text.
func streamEventCommitsOutput(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON,
		llm.SEThinkingSignature, llm.SERedactedThinking, llm.SEToolUseSignature:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageDelta, llm.SEMessageStop:
		return true
	default:
		return false
	}
}

// The [default] retry count against the same provider within the pre-commit safe
// window. The SDK's doStream retries only the connection phase (before the 200); once
// the stream starts, mid-stream drops / overloaded / in-stream 429 and other transient
// faults bubble straight up as model_error with zero retries. As long as not one token has been handed to the caller (!committed), replaying the exact same request duplicates no model output or tool side effects, so this adds a same-provider backoff retry layer to absorb such jitter before the whole intent re-runs.
// Overridable by an LLM profile's retry overrides / the global retry policy.
const sameProviderStreamRetries = 2

// LLM call stall guards. A provider stream that stops producing events (or a
// non-streaming request that never returns) must not hold a worker/planner
// slot forever: the attempt is cancelled and surfaces as a retryable error so
// same-provider retry, profile failover or an agent rerun continues.
var (
	llmStreamIdleTimeout = envSecondsDuration("THREATX_LLM_STREAM_IDLE_SECONDS", 240*time.Second)
	llmRequestTimeout    = envSecondsDuration("THREATX_LLM_REQUEST_TIMEOUT_SECONDS", 300*time.Second)
)

var errLLMStreamStalled = errors.New("llm stream idle timeout")

func envSecondsDuration(key string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	return time.Duration(n) * time.Second
}

// streamIdleWatchdog cancels an LLM stream attempt that produces no event for
// idle. bump() resets the idle clock on every received stream event.
type streamIdleWatchdog struct {
	last      atomic.Int64
	done      chan struct{}
	closeOnce sync.Once
}

func startStreamIdleWatchdog(idle time.Duration, cancel context.CancelCauseFunc) *streamIdleWatchdog {
	w := &streamIdleWatchdog{done: make(chan struct{})}
	w.last.Store(time.Now().UnixNano())
	if idle <= 0 {
		return w
	}
	go func() {
		t := time.NewTimer(idle)
		defer t.Stop()
		for {
			select {
			case <-w.done:
				return
			case <-t.C:
				last := time.Unix(0, w.last.Load())
				if rem := idle - time.Since(last); rem > 0 {
					t.Reset(rem)
					continue
				}
				cancel(fmt.Errorf("%w: no stream event received for %s", errLLMStreamStalled, idle))
				return
			}
		}
	}()
	return w
}

func (w *streamIdleWatchdog) bump() { w.last.Store(time.Now().UnixNano()) }
func (w *streamIdleWatchdog) stop() { w.closeOnce.Do(func() { close(w.done) }) }

// sameProviderRetryBackoff is the [default] backoff before retry attempt #attempt
// (0.5s, 1s…, capped at 4s) — same style as the SDK's exponential ladder but with a
// smaller cap so worker wrap-up/cancellation responsiveness is not dragged out. Exposed as variables so tests can zero the backoff.
var sameProviderRetryBackoff = func(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

// sameProviderRetryPolicy resolves which same-provider retry parameters this call
// uses: a configured count wins (negative = turn this retry layer off), a configured
// interval swaps exponential backoff for a fixed interval, and with neither set it stays byte-for-byte identical to before it was configurable.
func sameProviderRetryPolicy(r agent.RetryConfig) (retries int, backoff func(int) time.Duration) {
	retries, backoff = sameProviderStreamRetries, sameProviderRetryBackoff
	if r.StreamAttempts != 0 {
		retries = max(r.StreamAttempts, 0)
	}
	if r.StreamInterval > 0 {
		d := r.StreamInterval
		backoff = func(int) time.Duration { return d }
	}
	return retries, backoff
}

// isRetryableStreamError decides whether a "pre-commit stream failure" is worth replaying on the same provider.
// Transient transport breaks / provider overload / rate limiting recover on their own and are safe to retry; these three are not:
//   - quota exhausted: left to profile failover, don't burn retries here in vain
//   - context too long: replaying the same request is useless; the harness's reactive compaction is the backstop
//   - deterministic 4xx rejection (400/401/403/404/422): every provider would fail the same way
func isRetryableStreamError(err error) bool {
	if err == nil {
		return false
	}
	if isQuotaError(err) {
		return false
	}
	s := strings.ToLower(err.Error())
	// A 402 is billing exhaustion and a 429 advertising a long retry_after is a
	// plan/account lockout: neither recovers inside the same-provider retry
	// budget, so fail over immediately instead of burning 0.5s→4s backoff sleeps.
	if llmStatusCodeOf(s) == 402 || (llmStatusCodeOf(s) == 429 && retryAfterSeconds(s) > 10) {
		return false
	}
	if strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "status 413") {
		return false
	}
	for _, code := range []string{"status 400", "status 401", "status 402", "status 403", "status 404", "status 422"} {
		if strings.Contains(s, code) {
			return false
		}
	}
	// Everything else (transport reset/EOF/timeout, 408/429/5xx, in-stream error events
	// such as anthropic overloaded_error, etc.) is treated as transient and retryable.
	return true
}

// CompactionWindow mirrors current()'s precedence so the context window always
// matches the provider the role will actually stream on.
func (r *taskLLMRuntime) CompactionWindow() int {
	if _, cfg, _, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg.CompactionWindow()
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	chain, err := r.s.m.pg.TaskLLMProfiles(taskNum)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	if len(chain) == 0 {
		if _, cfg, ok := r.s.globalProvider(); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	minimum, healthy := 0, 0
	for _, entry := range chain {
		if p, err := r.s.m.pg.ProfileByID(entry.ProfileID); err == nil && p != nil && p.PoolExclude {
			continue
		}
		cfg, ok := r.s.loadProfileConfig(entry.ProfileID)
		if !ok {
			continue
		}
		window := cfg.CompactionWindow()
		if minimum == 0 || window < minimum {
			minimum = window
		}
		// The window only bounds failover to a profile that can actually serve
		// the run: quota-exhausted entries and profiles whose breaker is open are
		// skipped by the router, so a dead low-window profile must not shrink the
		// budget (it made long sessions refuse every request with ErrNoaBudget).
		if entry.Status != "" && entry.Status != "ready" {
			continue
		}
		if r.s.llmHealth != nil && r.s.llmHealth.IsOpen(entry.ProfileID) {
			continue
		}
		if healthy == 0 || window < healthy {
			healthy = window
		}
	}
	if healthy > 0 {
		return healthy
	}
	if minimum > 0 {
		return minimum
	}
	return (agent.Config{}).CompactionWindow()
}

// agentBindingProvider resolves the profile a role is explicitly bound to
// (agents.llm_profile_id) — the highest-precedence level for task agents. ok=false
// when the role has no binding or the bound profile no longer builds, so callers
// fall through to the task chain. A bound profile stays exclusive unless
// llm_pool_bind_fallback is on, which is what poolForBinding encodes. The
// returned id is the binding's profile, used to key breaker health when the
// returned provider is not the Pool.
func (s *Server) agentBindingProvider(agentKey string) (llm.Provider, agent.Config, int64, bool) {
	id := s.effectiveProfileForAgent(agentKey, nil)
	if id == nil {
		return nil, agent.Config{}, 0, false
	}
	prov, cfg, ok := s.providerForProfile(*id)
	if !ok {
		return nil, agent.Config{}, 0, false
	}
	return s.poolForBinding(*id, prov, cfg), cfg, *id, true
}

// fastCompactionProvider picks the healthy pool profile with the lowest EWMA
// latency, skipping excluded, open, overloaded, and rate-limited members, and the
// profile the primary already resolves to (excludeProfileID): the fallback must be
// a different profile than the one that just timed out, otherwise it burns the
// whole compaction budget on the same slow endpoint. Used as the compactor
// fallback after a primary timeout. Returns nil when no healthier alternative
// exists.
func (s *Server) fastCompactionProvider(primary llm.Provider, excludeProfileID int64) llm.Provider {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		return nil
	}
	var best llm.Provider
	bestEWMA := time.Duration(1<<63 - 1)
	bestInflight := int(^uint(0) >> 1)
	for _, p := range profs {
		if p == nil || p.PoolExclude || p.ID == excludeProfileID {
			continue
		}
		if s.llmHealth != nil && s.llmHealth.IsOpen(p.ID) {
			continue
		}
		prov, cfg, ok := s.providerForProfile(p.ID)
		if !ok || prov == nil || prov == primary {
			continue
		}
		load := llmpool.Load{}
		if s.llmHealth != nil {
			load = s.llmHealth.Load(p.ID, cfg.RatePerMinute)
		}
		if load.Overloaded || load.RateLimited {
			continue
		}
		if best == nil || load.EWMA < bestEWMA || (load.EWMA == bestEWMA && load.InFlight < bestInflight) {
			best, bestEWMA, bestInflight = prov, load.EWMA, load.InFlight
		}
	}
	return best
}

// globalProvider returns the process-wide provider (persisted active profile or
// environment config) — the last resort once a role has neither a binding nor a
// task chain.
func (s *Server) globalProvider() (llm.Provider, agent.Config, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, false
	}
	return s.llmProv, s.llmCfg, true
}

// globalProviderWithProfile is globalProvider plus the llm_profiles row the
// provider was built from (0 for an environment-only configuration). The id is
// read under the same lock as the provider so the pair cannot be mixed across
// an applyLLM rebuild.
func (s *Server) globalProviderWithProfile() (llm.Provider, agent.Config, int64, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, 0, false
	}
	return s.llmProv, s.llmCfg, s.llmHealthProfileID, true
}

// defaultProfileProvider resolves the default llm_profiles row (is_default=true)
// directly. Tasks reloaded with llm_profile_id NULL (no explicit pin or chain)
// must still claim work when the global provider was not installed at startup.
func (s *Server) defaultProfileProvider() (llm.Provider, agent.Config, int64, bool) {
	if s.m == nil || s.m.pg == nil {
		return nil, agent.Config{}, 0, false
	}
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return nil, agent.Config{}, 0, false
	}
	prov, cfg, ok := s.providerForProfile(p.ID)
	if !ok {
		return nil, agent.Config{}, 0, false
	}
	return prov, cfg, p.ID, true
}

// taskRuntimeAvailable reports whether every listed role can resolve a provider
// under the runtime precedence in current(): the role's own binding first, then
// the task chain, then global. An exhausted chain is a hard stop for unbound
// roles rather than a silent fall through to global — same as current().
func (s *Server) taskRuntimeAvailable(t *Task, agentKeys ...string) bool {
	if t == nil || len(agentKeys) == 0 {
		return false
	}
	state := t.llmStateSnapshot()
	unboundReady := false
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID != nil {
			_, _, unboundReady = s.providerForProfile(*state.ActiveID)
		}
	} else {
		_, _, unboundReady = s.globalProvider()
		if !unboundReady {
			_, _, _, unboundReady = s.defaultProfileProvider()
		}
	}
	for _, key := range agentKeys {
		if _, _, _, ok := s.agentBindingProvider(key); ok {
			continue
		}
		if !unboundReady {
			return false
		}
	}
	return true
}

func (s *Server) invalidateTaskAgents() {
	s.taskAgentMu.Lock()
	s.taskAgents = map[string]*taskAgentBundle{}
	s.taskAgentMu.Unlock()
}

func (s *Server) agentsForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		return bundle
	}
	goalRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "goals"}
	plannerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner"}
	workerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker"}
	mainRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "mainagent"}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	window := workerRuntime.CompactionWindow()
	wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window, s.agentMaxTurns("worker"))
	wk.SetFindingRecorder(s.evidenceStore())
	wk.SetFindingRecordedHook(s.onFindingRecorded)
	wk.SetTriageClient(s.triageClient()) // advisory dedup on report_finding (nil = off)
	s.applyTriageThreshold()             // stored suppression threshold (cheap, idempotent)
	wk.SetCompactionWindowResolver(workerRuntime.CompactionWindow)
	wk.SetNonStreaming(workerRuntime.nonStreaming) // per the task's currently active profile streaming switch (read every turn)
	wk.SetMaxTokens(workerRuntime.maxTokens)       // as above, the output cap also follows the currently active profile
	wk.SetNoaEnabled(s.m.NoaCompactionEnabled)     // experimental: noa context compaction (platform-level switch, read every run)
	wk.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	wk.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	wk.SetBrowserCapture(s.m.StartBrowserCapture, s.m.StopBrowserCapture)
	wk.SetChallengeSolver(s.solveChallenge)
	if s.m.traffic != nil {
		wk.SetGateTraffic(s.m.traffic)
	}
	wk.SetWebSearch(s.webSearchFor("worker"))
	wk.SetConstraintInject(s.constraintInjectWorker) // operation-constraint injection into the worker (configurable, on by default)
	plannerRunSeconds := s.agentRunSeconds("planner")
	if plannerRunSeconds <= 0 {
		plannerRunSeconds = 1200 // hard per-round backstop even when "unlimited"
	}
	pl := agent.NewPlanner(plannerRuntime, "task-router", s.m.dir, tx, plannerRuntime.CompactionWindow(), s.agentMaxTurns("planner"))
	pl.SetRunTimeout(time.Duration(plannerRunSeconds) * time.Second)
	pl.SetWakeWorkers(t.NotifyWorkers)
	pl.SetTaskWorkers(func() int { return s.m.Workers() })
	pl.SetFindingRecorder(s.evidenceStore())
	pl.SetTriageClient(s.triageClient()) // the planner registers findings too (wrap-up paths)
	pl.SetFindingRecordedHook(s.onFindingRecorded)
	pl.SetCompactionWindowResolver(plannerRuntime.CompactionWindow)
	pl.SetNonStreaming(plannerRuntime.nonStreaming)
	pl.SetMaxTokens(plannerRuntime.maxTokens)
	pl.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (platform-level switch, read every run)
	pl.SetKillWork(s.engine.KillWork)
	pl.SetSteerWork(s.engine.SteerWork)
	pl.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	pl.SetBrowserCapture(s.m.StartBrowserCapture, s.m.StopBrowserCapture)
	pl.SetChallengeSolver(s.solveChallenge)
	pl.SetWebSearch(s.webSearchFor("planner"))
	pl.SetConstraintInject(s.constraintInjectPlanner) // operation-constraint injection into the planner (configurable, on by default)
	// Stall escalation: a stalled planning round (not a transient provider error)
	// may switch this task's failover chain head to a stronger configured profile.
	pl.SetStallEscalation(func(ctx context.Context, taskID int64, reason string, failures int) error {
		return s.escalateStalledTask(t, reason, failures)
	})
	// cold-digest §7: background compaction of cold nodes. This per-task planner set
	// (agentsForTask) is exactly what the engine actually drives through the authoritative
	// resolver, so the Compactor must hook in here. The planner provider goes through task routing (§4: same model as the agent, resolved with the task's LLM chain); compaction uses Complete to generate the body in one shot.
	compactorProv := llm.Provider(plannerRuntime)
	compactor := agent.NewCompactor(compactorProv, "task-router")
	if raw := strings.TrimSpace(os.Getenv("THREATX_COMPACTION_PROFILE_ID")); raw != "" {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil && id > 0 {
			if prov, _, ok := s.providerForProfile(id); ok {
				compactorProv = prov
				compactor = agent.NewCompactor(compactorProv, "task-router")
			}
		}
	}
	// The chain head the planner/worker runtime resolves to right now: the
	// fallback must not be that same profile (the pointer compare inside
	// fastCompactionProvider can't see it because the primary is a task router).
	var primaryProfileID int64
	if t != nil && t.ActiveLLMProfileID != nil {
		primaryProfileID = *t.ActiveLLMProfileID
	}
	if fb := s.fastCompactionProvider(compactorProv, primaryProfileID); fb != nil {
		compactor.SetFallbackProvider(fb)
	} else if compactorProv != plannerRuntime {
		compactor.SetFallbackProvider(plannerRuntime)
	} else {
		compactor.SetFallbackProvider(workerRuntime)
	}
	pl.SetCompactor(compactor)
	// RSI shadow mode: select evidence-backed lessons for this task. Off by
	// default; shadow logs what would be shown, inject appends the block.
	s.wireTaskLessons(t, wk, pl)
	main := agent.NewMainAgent(mainRuntime, "task-router", s.m.dir, tx, mainRuntime.CompactionWindow(), s.agentMaxTurns("mainagent"))
	main.SetFindingRecorder(s.evidenceStore())
	main.SetCompactionWindowResolver(mainRuntime.CompactionWindow)
	main.SetNonStreaming(mainRuntime.nonStreaming)
	main.SetFindingRecordedHook(s.onFindingRecorded)
	main.SetMaxTokens(mainRuntime.maxTokens)
	main.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (platform-level switch, read every run)
	main.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	main.SetBrowserCapture(s.m.StartBrowserCapture, s.m.StopBrowserCapture)
	main.SetChallengeSolver(s.solveChallenge)
	main.SetWebSearch(s.webSearchFor("mainagent"))
	main.SetSteerWork(s.engine.SteerWork) // steer_work: real-time course correction on running work by a human
	bundle := &taskAgentBundle{
		runtime: goalRuntime, plannerRuntime: plannerRuntime, workerRuntime: workerRuntime,
		mainRuntime: mainRuntime, pl: pl, wk: wk, main: main,
	}
	s.taskAgents[t.ID] = bundle
	return bundle
}

func (s *Server) syncTaskLLMState(pt *db.Task) {
	if pt == nil {
		return
	}
	id := fmt.Sprintf("%d", pt.ID)
	s.m.mu.Lock()
	if task := s.m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason, pt.LLMRotate)
	}
	s.m.mu.Unlock()
}

func (s *Server) emitTaskLLMTransition(t *Task, transition db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	previous := s.llmAuditProfile(transition.PreviousProfileID)
	var next *llmAuditProfile
	if transition.NextProfileID != nil {
		next = s.llmAuditProfile(*transition.NextProfileID)
	}
	mode := "automatic"
	kind := "llm_switch"
	reasonLabel := "failed consecutive calls"
	if isQuotaExhaustedError(cause) {
		reasonLabel = "quota exhausted"
	}
	summary := fmt.Sprintf("%s %s", llmAuditProfileLabel(previous), reasonLabel)
	if transition.NextProfileID != nil {
		summary += fmt.Sprintf(", subsequent calls switched to %s", llmAuditProfileLabel(next))
	} else {
		mode = "exhausted"
		kind = "llm_failover"
		summary += ", profile chain exhausted"
	}
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: mode, Reason: cause.Error(), Previous: previous, Next: next,
	}, LLMError: s.llmErrorInfoFor(cause, previous, next)})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: kind, IsError: transition.ChainExhausted, Summary: summary, Detail: cause.Error(), Metadata: metadata})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}

// llmErrorInfoFor builds the structured llm_error payload for a failover
// transition activity. It classifies cause, then fills profile identity and the
// failover target only when the wrapped error did not already carry them.
func (s *Server) llmErrorInfoFor(cause error, previous, next *llmAuditProfile) *agent.LLMErrorInfo {
	info := agent.LLMErrorInfoFor(cause)
	if info == nil {
		return nil
	}
	if previous != nil &&
		(info.ProfileID == 0 || info.ProfileID == previous.ID) &&
		(info.Model == "" || info.Model == previous.Model) &&
		(info.ProfileName == "" || info.ProfileName == previous.Name) &&
		(info.Provider == "" || info.Provider == previous.Format) {
		if info.ProfileID == 0 {
			info.ProfileID = previous.ID
		}
		if info.ProfileName == "" {
			info.ProfileName = previous.Name
		}
		if info.Provider == "" {
			info.Provider = previous.Format
		}
		if info.Model == "" {
			info.Model = previous.Model
		}
	}
	if next != nil && info.FailoverTo == "" {
		info.FailoverTo = next.Name
		if info.FailoverTo == "" {
			info.FailoverTo = next.Model
		}
		if info.FailoverTo == "" {
			info.FailoverTo = fmt.Sprintf("profile #%d", next.ID)
		}
	}
	return info
}

func (s *Server) llmAuditProfile(id int64) *llmAuditProfile {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return &llmAuditProfile{ID: id, Name: fmt.Sprintf("profile #%d", id)}
	}
	return &llmAuditProfile{ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model}
}

func llmAuditProfileLabel(profile *llmAuditProfile) string {
	if profile == nil {
		return "default profile"
	}
	name := profile.Name
	if name == "" {
		name = fmt.Sprintf("profile #%d", profile.ID)
	}
	detail := []string{}
	if profile.Format != "" {
		detail = append(detail, profile.Format)
	}
	if profile.Model != "" {
		detail = append(detail, profile.Model)
	}
	if len(detail) == 0 {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, strings.Join(detail, " / "))
}

func sameOptionalID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *Server) emitManualTaskLLMSwitch(t *Task, previousID, nextID *int64) db.Activity {
	previous := (*llmAuditProfile)(nil)
	next := (*llmAuditProfile)(nil)
	if previousID != nil {
		previous = s.llmAuditProfile(*previousID)
	}
	if nextID != nil {
		next = s.llmAuditProfile(*nextID)
	}
	summary := fmt.Sprintf("user manually switched the task LLM from %s to %s", llmAuditProfileLabel(previous), llmAuditProfileLabel(next))
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "manual", Reason: "user manually switched the task LLM", Previous: previous, Next: next,
	}})
	return s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: metadata})
}

// reasoningRank orders configured reasoning strength for stall escalation.
// Non-reasoning profiles rank 0; thinking enabled / higher reasoning effort
// rank higher. The exact model is never guessed from its name.
func (s *Server) profileUsableInTaskChain(profileID int64) bool {
	if s == nil || s.m == nil || s.m.pg == nil || profileID <= 0 {
		return false
	}
	p, err := s.m.pg.ProfileByID(profileID)
	if err != nil || p == nil || p.PoolExclude {
		return false
	}
	_, _, ok := s.providerForProfile(profileID)
	return ok
}

// effectiveTaskChainProfileID returns the active chain head when usable, otherwise
// the first ready non-pool_exclude profile in the task chain.
func (s *Server) effectiveTaskChainProfileID(pt *db.Task) int64 {
	if pt == nil {
		return 0
	}
	if pt.ActiveLLMProfileID != nil && s.profileUsableInTaskChain(*pt.ActiveLLMProfileID) {
		return *pt.ActiveLLMProfileID
	}
	for _, id := range pt.ReadyLLMProfileIDs {
		if s.profileUsableInTaskChain(id) {
			return id
		}
	}
	for _, id := range pt.LLMProfileIDs {
		if s.profileUsableInTaskChain(id) {
			return id
		}
	}
	return 0
}

func reasoningRank(p *db.LLMProfile) int {
	if p == nil {
		return 0
	}
	rank := 0
	switch strings.ToLower(strings.TrimSpace(p.ThinkingType)) {
	case "enabled":
		rank += 1
	}
	switch strings.ToLower(strings.TrimSpace(p.ReasoningEffort)) {
	case "low":
		rank += 2
	case "medium":
		rank += 3
	case "high":
		rank += 4
	case "xhigh":
		rank += 5
	case "max":
		rank += 6
	}
	return rank
}

// selectStrongerProfile chooses the task-scoped escalation target. Configured
// escalation_profile_ids take priority; otherwise the strongest profile already
// present in the task's failover chain that outranks the active one wins.
func (s *Server) selectStrongerProfile(taskID int64, currentID int64, configured []int64, chainIDs []int64) (int64, bool) {
	usable := func(id int64) bool {
		if id <= 0 || id == currentID {
			return false
		}
		_, _, ok := s.providerForProfile(id)
		return ok
	}
	for _, id := range configured {
		if usable(id) {
			return id, true
		}
	}
	currentRank := 0
	if cur, err := s.m.pg.ProfileByID(currentID); err == nil {
		currentRank = reasoningRank(cur)
	}
	bestID, bestRank := int64(0), currentRank
	for _, id := range chainIDs {
		if !usable(id) {
			continue
		}
		p, err := s.m.pg.ProfileByID(id)
		if err != nil || p == nil {
			continue
		}
		if rank := reasoningRank(p); rank > bestRank {
			bestID, bestRank = id, rank
		}
	}
	return bestID, bestID > 0
}

// escalateStalledTask applies the task-scoped stall escalation policy: only a
// persisted stalled state at or above the configured threshold switches the
// task's failover chain head, and the switch is audited as a task activity.
func (s *Server) escalateStalledTask(t *Task, reason string, failures int) error {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return nil
	}
	taskNum, err := parseTaskID(t.ID)
	if err != nil {
		return err
	}
	mode, err := s.m.pg.GetTaskExecutionMode(taskNum)
	if err != nil {
		return err
	}
	threshold := db.DefaultStallEscalationThreshold
	var configured []int64
	if mode != nil {
		threshold = mode.Options.EffectiveStallThreshold()
		configured = mode.Options.EscalationProfileIDs
	}
	if failures < threshold {
		return nil
	}
	pt, err := s.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return err
	}
	currentID := int64(0)
	if pt.ActiveLLMProfileID != nil {
		currentID = *pt.ActiveLLMProfileID
	} else if pt.LLMProfileID != nil {
		currentID = *pt.LLMProfileID
	}
	nextID, ok := s.selectStrongerProfile(taskNum, currentID, configured, pt.LLMProfileIDs)
	if !ok || nextID <= 0 {
		return nil
	}
	switched, err := s.m.pg.PromoteTaskLLMProfile(taskNum, nextID, reason)
	if err != nil {
		return err
	}
	if !switched {
		return nil
	}
	if refreshed, gerr := s.m.pg.GetTask(taskNum); gerr == nil && refreshed != nil {
		s.syncTaskLLMState(refreshed)
	}
	if err := s.m.pg.RecordTaskStallEscalation(taskNum, nextID, reason); err != nil {
		log.Printf("[stall-escalation] task %s failed to persist escalation bookkeeping: %v", t.ID, err)
	}
	var previousIDPtr *int64
	if currentID > 0 {
		previousIDPtr = &currentID
	}
	previous := (*llmAuditProfile)(nil)
	if previousIDPtr != nil {
		previous = s.llmAuditProfile(*previousIDPtr)
	}
	next := s.llmAuditProfile(nextID)
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "stall_escalation", Reason: reason, Previous: previous, Next: next,
	}})
	summary := fmt.Sprintf("planner stalled (%d round(s)); task LLM escalated from %s to %s", failures, llmAuditProfileLabel(previous), llmAuditProfileLabel(next))
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: reason, Metadata: metadata})
	log.Printf("[stall-escalation] task %s: %s", t.ID, summary)
	return nil
}
