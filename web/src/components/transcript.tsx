"use client";

import * as React from "react";

import {
  ArrowRightLeft,
  CheckIcon,
  ChevronDown,
  ChevronRight,
  CircleStop,
  Clock,
  CrosshairIcon,
  Flag,
  Loader2,
  MessageSquare,
  PaperclipIcon,
  RefreshCw,
  Send,
  ShieldAlertIcon,
  Terminal,
  UserIcon,
  Wrench,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ApprovalDetail } from "@/components/approval-records";
import { CopyButton } from "@/components/copy-button";
import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { reportsBashExit127 } from "@/lib/bash-exit-status";
import { formatBytes } from "@/lib/format";
import { assembleMessageBody, type MessageDetailStep, mergeMessageRuns } from "@/lib/transcript-message";
import { splitPreview } from "@/lib/transcript-preview";
import type { Activity, InterceptPending, RunInterruptionInfo } from "@/lib/types";

// ---- per-agent lane color (planner + work#1/#2/#3 …) ---------------------------
const workerColors = [
  "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  "border-violet-500/40 bg-violet-500/10 text-violet-700 dark:text-violet-300",
  "border-teal-500/40 bg-teal-500/10 text-teal-700 dark:text-teal-300",
  "border-pink-500/40 bg-pink-500/10 text-pink-700 dark:text-pink-300",
  "border-orange-500/40 bg-orange-500/10 text-orange-700 dark:text-orange-300",
];
function workerColor(name: string): string {
  if (name === "planner") return "border-amber-500/45 bg-amber-500/10 text-amber-700 dark:text-amber-300";
  if (name === "mainagent") return "border-primary/40 bg-primary/10 text-foreground";
  const m = /#(\d+)/.exec(name);
  const i = m ? (parseInt(m[1], 10) - 1) % workerColors.length : 0;
  return workerColors[Math.max(0, i)];
}

const chip = (worker: string) =>
  "ops-agent-chip shrink-0 rounded-sm border px-1.5 py-0.5 font-mono text-[10px] font-medium " + workerColor(worker);

// useInView latches true when the ref'd element first comes within `rootMargin` of
// the enclosing scroll viewport. Blocks that always show their full body (user
// bubbles, answers) use it to defer fetching that body until they're about to be
// seen — so opening a long thread doesn't fire a detail request for every off-
// screen step. Observes the ScrollArea viewport (falls back to eager load when
// IntersectionObserver is unavailable, e.g. SSR).
function useInView(rootMargin = "400px"): [React.RefObject<HTMLDivElement | null>, boolean] {
  const ref = React.useRef<HTMLDivElement | null>(null);
  const [inView, setInView] = React.useState(false);
  React.useEffect(() => {
    if (inView) return; // latch: once seen, stop observing
    const el = ref.current;
    if (!el) return;
    if (typeof IntersectionObserver === "undefined") {
      setInView(true);
      return;
    }
    const root = el.closest('[data-slot="scroll-area-viewport"]') as HTMLElement | null;
    const ob = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) setInView(true);
      },
      { root, rootMargin },
    );
    ob.observe(el);
    return () => ob.disconnect();
  }, [inView, rootMargin]);
  return [ref, inView];
}

// A tool group pairs a tool_use with its matching tool_result (by tool_use_id);
// a run of consecutive conversational steps (text/thinking/result) from the same
// agent is one "message".
type Group =
  | { type: "user"; key: number; step: Activity; intent?: boolean }
  | { type: "answer"; key: number; step: Activity }
  | { type: "round"; key: number; label: string }
  | { type: "tool"; key: number; worker: string; use?: Activity; result?: Activity }
  | { type: "msg"; key: number; worker: string; steps: Activity[] }
  | { type: "intercept"; key: number; step: Activity }
  | { type: "llm_error"; key: number; step: Activity; count: number }
  | { type: "operator_prompt"; key: number; step: Activity; reply?: Activity }
  | { type: "run_interruption"; key: number; step: Activity; count: number };

function groupSteps(steps: Activity[], chat: boolean): Group[] {
  const out: Group[] = [];
  const byToolId = new Map<string, Extract<Group, { type: "tool" }>>();
  for (const s of steps) {
    if (s.kind === "usage") continue; // live token-usage marker — not a rendered step
    if (s.kind === "round") {
      out.push({ type: "round", key: s.seq, label: s.summary || t("New round") }); // planner round boundary
      continue;
    }
    if (s.kind === "intercept_request") {
      out.push({ type: "intercept", key: s.seq, step: s });
      continue;
    }
    // Structured provider failures render as a calm status card, never the raw
    // error blob. Consecutive identical failures dedupe into one row with a count.
    const llmErr = s.metadata?.llm_error;
    const llmCardKind =
      s.kind === "llm_switch" || s.kind === "llm_failover"
        ? true
        : s.is_error === true && (s.kind === "result" || s.kind === "text");
    if (llmErr && llmCardKind) {
      const last = out[out.length - 1];
      if (last && last.type === "llm_error" && sameLLMError(last.step, s)) {
        last.count++;
        continue;
      }
      out.push({ type: "llm_error", key: s.seq, step: s, count: 1 });
      continue;
    }
    // Structured run-interruption/terminal-state payloads render as a calm
    // status card. Older messages without metadata are recognised by their
    // "(run interrupted: ...)" summary and parsed lazily inside the card.
    // Checked after llm_error: a model_error terminal can carry both, and the
    // provider-failure card is the more useful one there.
    const hasRI = !!s.metadata?.run_interruption;
    const legacyRI = !hasRI && s.kind === "result" && isLegacyInterruptionSummary(s.summary);
    if ((hasRI || legacyRI) && s.kind === "result") {
      const last = out[out.length - 1];
      if (last && last.type === "run_interruption" && sameRunInterruption(last.step, s)) {
        last.count++;
        continue;
      }
      out.push({ type: "run_interruption", key: s.seq, step: s, count: 1 });
      continue;
    }
    // ask_operator turns arrive as user-role activities flagged with
    // metadata.operator_prompt; they get inline reply controls, not a plain bubble.
    if ((s.kind === "user" || s.kind === "intent") && s.metadata?.operator_prompt && s.intent_id) {
      out.push({ type: "operator_prompt", key: s.seq, step: s });
      continue;
    }
    if (s.kind === "user" || s.kind === "intent") {
      // human turn OR the LLM-generated intent leading a worker session — both are
      // right-aligned bubbles; `intent` swaps the avatar to a non-human icon.
      out.push({ type: "user", key: s.seq, step: s, intent: s.kind === "intent" });
      continue;
    }
    // In a chat (main agent) the assistant's text/result IS the answer — render it
    // full (markdown), never collapsed. thinking still folds into a compact block.
    if (s.kind === "result" || (chat && s.kind === "text")) {
      out.push({ type: "answer", key: s.seq, step: s });
      continue;
    }
    if (s.kind === "tool_use") {
      const g: Extract<Group, { type: "tool" }> = { type: "tool", key: s.seq, worker: s.worker, use: s };
      if (s.tool_use_id) byToolId.set(s.tool_use_id, g);
      out.push(g);
      continue;
    }
    if (s.kind === "tool_result") {
      // bind to its tool_use by id (NOT adjacency — tools can run in parallel)
      const g = s.tool_use_id ? byToolId.get(s.tool_use_id) : undefined;
      if (g && !g.result) g.result = s;
      else out.push({ type: "tool", key: s.seq, worker: s.worker, result: s }); // orphan result
      continue;
    }
    const last = out[out.length - 1];
    if (last && last.type === "msg" && last.worker === s.worker) last.steps.push(s);
    else out.push({ type: "msg", key: s.seq, worker: s.worker, steps: [s] });
  }
  // Pair each operator prompt with the first plain user reply that follows it on
  // the same intent, so a resolved prompt shows its answer instead of stale buttons.
  const repliesByIntent = new Map<string, Activity[]>();
  for (const s of steps) {
    if (s.kind === "user" && s.intent_id && !s.metadata?.operator_prompt) {
      const list = repliesByIntent.get(s.intent_id);
      if (list) list.push(s);
      else repliesByIntent.set(s.intent_id, [s]);
    }
  }
  const consumed = new Map<string, number>();
  for (const g of out) {
    if (g.type !== "operator_prompt" || !g.step.intent_id) continue;
    const iid = g.step.intent_id;
    const list = repliesByIntent.get(iid) ?? [];
    let idx = consumed.get(iid) ?? 0;
    while (idx < list.length && list[idx].seq <= g.step.seq) idx++;
    if (idx < list.length) {
      g.reply = list[idx];
      consumed.set(iid, idx + 1);
    }
  }
  return out;
}

// sameLLMError reports whether two consecutive error steps describe the same
// provider failure, so repeats collapse into one card with a count badge.
function sameLLMError(a: Activity, b: Activity): boolean {
  const x = a.metadata?.llm_error;
  const y = b.metadata?.llm_error;
  if (!x || !y) return false;
  return (
    x.kind === y.kind &&
    x.summary === y.summary &&
    x.provider === y.provider &&
    x.model === y.model &&
    x.profile_id === y.profile_id &&
    x.failover_to === y.failover_to
  );
}

// isLegacyInterruptionSummary recognises pre-metadata terminal-state rows by
// the summary shapes terminalText has always emitted.
function isLegacyInterruptionSummary(summary: string): boolean {
  return /^\((run interrupted:|paused for operator input:|no text summary; terminal state)/.test(summary);
}

// interruptionDedupeKey collapses consecutive shutdown interruptions (one per
// worker, same restart window) into a single card; every other terminal state
// keeps its own row.
function interruptionDedupeKey(s: Activity): string {
  const info = s.metadata?.run_interruption;
  if (info?.cause === "shutdown") return "shutdown";
  if (!info && /shutting down|shutdown/i.test(s.summary)) return "shutdown";
  return "step:" + s.seq;
}

function sameRunInterruption(a: Activity, b: Activity): boolean {
  return interruptionDedupeKey(a) === interruptionDedupeKey(b);
}

// parseLegacyInterruption recovers the structured fields of a terminal-state
// row from its Markdown detail block ("- **Terminal state**: `x` - ..." etc).
// Returns null when the detail does not look like a terminalText render.
function parseLegacyInterruption(summary: string, detail: string): RunInterruptionInfo | null {
  if (!detail || !isLegacyInterruptionSummary(summary)) return null;
  const inner = summary.replace(/^\(/, "").replace(/\)$/, "");
  const info: RunInterruptionInfo = { terminal_state: "", summary: inner, will_retry: false };
  const bullet = (label: string): string | undefined => {
    const m = new RegExp(`- \\*\\*${label}\\*\\*:?\\s*(\\([^\\n]*\\)|[^\\n]*)`, "i").exec(detail);
    return m?.[1]?.trim();
  };
  const tick = bullet("Terminal state");
  if (tick) {
    const tm = /`([^`]+)`/.exec(tick);
    info.terminal_state = tm?.[1] ?? tick;
  }
  const causeBullet = bullet("Interruption cause");
  if (causeBullet) {
    const cm = /`([^`]+)`/.exec(causeBullet);
    if (cm) info.cause = cm[1];
  }
  // "(paused for operator input: ...)" rows written by the engine carry no
  // bullet block; classify them directly from the summary.
  if (!info.cause && /^paused for operator input/.test(inner)) {
    info.cause = "operator_handoff";
    info.summary = t("Paused for operator input");
  }
  info.will_retry = [
    "shutdown",
    "paused_on_reload",
    "paused_race_guard",
    "paused_by_user",
    "work_paused_by_user",
    "paused_by_orchestrator",
    "operator_handoff",
    "work_claim_lost",
    "chat_paused_with_task",
  ].includes(info.cause ?? "");
  const errB = bullet("Underlying error");
  if (errB) {
    const em = /`([^`]*)`/.exec(errB);
    info.underlying_error = em?.[1] ?? errB;
  }
  const exB = bullet("Executed");
  const tm2 = exB ? /(\d+)\s+model turns?/.exec(exB) : null;
  if (tm2) info.turns = parseInt(tm2[1], 10);
  const durB = bullet("Run duration");
  if (durB) {
    // Go Duration.String() shapes: "46.6s", "1m30s", "1h2m3s".
    const dm = /(?:(\d+)h)?(?:(\d+)m)?([\d.]+)s/.exec(durB);
    if (dm) {
      info.duration_s = parseInt(dm[1] ?? "0", 10) * 3600 + parseInt(dm[2] ?? "0", 10) * 60 + parseFloat(dm[3]);
    }
  }
  const tokB = bullet("Total tokens");
  if (tokB) {
    const num = (k: string) => {
      const m = new RegExp(`${k} (\\d+)`).exec(tokB);
      return m ? parseInt(m[1], 10) : 0;
    };
    info.tokens = {
      input: num("input"),
      output: num("output"),
      cache_read: num("cache read"),
      cache_write: num("cache write"),
    };
  }
  const toolB = bullet("Tool in flight at interruption") ?? bullet("Last tool before interruption");
  if (toolB) {
    const lm = /`([^`]+)`/.exec(toolB);
    if (lm) info.last_tool = { name: lm[1], status: /no result returned/.test(toolB) ? "in_flight" : "completed" };
  }
  if (info.stage === undefined) {
    info.stage =
      info.terminal_state === "aborted_tools"
        ? "tool_execution"
        : info.terminal_state === "aborted_model" || info.terminal_state === "aborted_streaming"
          ? "model_output"
          : "unknown";
  }
  return info;
}

const kindLabel = (k: string) => (k === "thinking" ? t("Thinking") : k === "result" ? t("Summary") : t("Note"));

function ActivityTime({ ts }: { ts: string }) {
  const date = new Date(ts);
  if (!ts || Number.isNaN(date.getTime())) return null;
  return (
    <time
      dateTime={date.toISOString()}
      title={date.toLocaleString(intlLocale)}
      className="text-[10px] text-muted-foreground tabular-nums"
      suppressHydrationWarning
    >
      {date.toLocaleString(intlLocale, {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })}
    </time>
  );
}

// toolInputText renders a tool_use input for display. For Bash it pulls the shell
// command out of the raw input JSON ({"command":…,"description":…}) so the UI shows
// the command itself instead of JSON; other tools fall back to the raw text.
function toolInputText(tool: string, raw: string): string {
  if (tool !== "Bash") return raw;
  // full input (expanded detail): parse and pull the command out.
  try {
    const o = JSON.parse(raw);
    if (o && typeof o.command === "string") return o.command;
  } catch {
    // collapsed-row summaries are truncated to ~200 chars by the backend, so the
    // JSON tail is cut off and JSON.parse fails — fall through and extract the
    // "command" field by hand, tolerating the missing closing quote.
  }
  const m = raw.match(/"command"\s*:\s*"((?:\\.|[^"\\])*)/);
  if (m) {
    try {
      // re-wrap the captured body and parse to unescape \n, \", \\, etc.
      return JSON.parse('"' + m[1] + '"');
    } catch {
      // truncated mid-escape — unescape the common sequences best-effort.
      return m[1].replace(/\\(["\\/nrt])/g, (_s, c) => (c === "n" ? "\n" : c === "r" ? "\r" : c === "t" ? "\t" : c));
    }
  }
  return raw;
}

// InterceptCard renders an inline intercept_request approval card. The pending_id
// is extracted from the summary (format: "tool X requests approval (#N)") so buttons are
// available immediately without waiting for the detail load.
function InterceptCard({ step, getDetail }: { step: Activity; getDetail: (seq: number) => Promise<string> }) {
  // extract pending_id from summary: "tool Bash requests approval (#42)"
  const pendingId = React.useMemo(() => {
    const m = /\(#(\d+)\)/.exec(step.summary);
    return m ? parseInt(m[1], 10) : null;
  }, [step.summary]);

  const toolName = React.useMemo(() => {
    const m = /tool\s+(\S+)\s+requests/.exec(step.summary);
    return m ? m[1] : step.summary;
  }, [step.summary]);

  const [detail, setDetail] = React.useState<Record<string, unknown> | null>(null);
  const [decided, setDecided] = React.useState<"allowed" | "denied" | "timeout" | null>(null);
  const [deciding, setDeciding] = React.useState(false);
  const [expanded, setExpanded] = React.useState(false);
  const [pending, setPending] = React.useState<InterceptPending | null>(null);
  const [statusError, setStatusError] = React.useState("");
  const [retry, setRetry] = React.useState(0);

  // Load persisted detail JSON + check the real current status from the backend
  // so that a page refresh shows the already-decided state instead of re-offering buttons.
  React.useEffect(() => {
    let live = true;
    getDetail(step.seq)
      .then((raw) => {
        if (!live || !raw) return;
        try {
          setDetail(JSON.parse(raw));
        } catch {
          /* ignore */
        }
      })
      .catch(() => {
        /* ignore */
      });
    return () => {
      live = false;
    };
  }, [step.seq, getDetail]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: Retry explicitly reloads the same approval after a failed request.
  React.useEffect(() => {
    if (!pendingId) return;
    let live = true;
    api
      .interceptGetOne(pendingId)
      .then((p) => {
        if (!live) return;
        setPending(p);
        setStatusError("");
        if (p.status !== "pending") setDecided(p.status as "allowed" | "denied" | "timeout");
      })
      .catch((error) => {
        if (live) setStatusError((error as Error).message || t("Failed to load approval details"));
      });
    return () => {
      live = false;
    };
  }, [pendingId, retry]);

  async function decide(decision: "allowed" | "denied") {
    if (step.inherited || !pendingId || deciding) return;
    setDeciding(true);
    try {
      await api.interceptDecide(pendingId, decision);
      setDecided(decision);
      toast.success(decision === "allowed" ? t("Execution allowed") : t("Execution denied"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setDeciding(false);
    }
  }

  const inputStr = detail?.input ? JSON.stringify(detail.input).slice(0, 200) : null;

  const row = pending
    ? { ...pending, status: decided || pending.status, conv_title: "", conv_agent_key: "", rule_name: "" }
    : null;

  return (
    <div className="my-2 rounded-lg border border-amber-400/50 bg-amber-50/40 dark:bg-amber-950/15 p-3 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-2 min-w-0">
          <ShieldAlertIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" />
          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-1.5 font-medium">
              <span className="text-amber-700 dark:text-amber-400">{t("Approval request")}</span>
              <code className="rounded bg-amber-100 dark:bg-amber-900/50 px-1 font-mono text-amber-800 dark:text-amber-300">
                {toolName}
              </code>
              {pendingId && <span className="text-muted-foreground">#{pendingId}</span>}
            </div>
            {inputStr && <p className="font-mono text-muted-foreground truncate">{inputStr}</p>}
          </div>
        </div>

        {step.inherited ? (
          <Badge variant="outline">{t("History · Read-only")}</Badge>
        ) : decided ? (
          <span
            className={
              "shrink-0 rounded px-2 py-0.5 text-[11px] font-medium " +
              (decided === "allowed"
                ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-400"
                : decided === "timeout"
                  ? "bg-zinc-100 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400"
                  : "bg-red-100 text-red-700 dark:bg-red-900/40 dark:text-red-400")
            }
          >
            {decided === "allowed" ? t("Allowed") : decided === "timeout" ? t("Timed out") : t("Denied")}
          </span>
        ) : (
          <div className="flex shrink-0 gap-1.5">
            <Button
              size="sm"
              className="h-6 px-2 text-xs"
              disabled={deciding || !pendingId}
              onClick={() => decide("allowed")}
            >
              <CheckIcon className="h-3 w-3" />
              {t("Allow")}
            </Button>
            <Button
              size="sm"
              variant="destructive"
              className="h-6 px-2 text-xs"
              disabled={deciding || !pendingId}
              onClick={() => decide("denied")}
            >
              <XIcon className="h-3 w-3" />
              {t("Deny")}
            </Button>
          </div>
        )}
      </div>
      {pendingId ? (
        <Collapsible open={expanded} onOpenChange={setExpanded} className="mt-2 min-w-0">
          <CollapsibleTrigger asChild>
            <Button
              variant="ghost"
              size="sm"
              aria-label={expanded ? t("Collapse approval details") : t("Expand approval details")}
            >
              {expanded ? <ChevronDown data-icon="inline-start" /> : <ChevronRight data-icon="inline-start" />}
              {expanded ? t("Collapse approval details") : t("Expand approval details")}
            </Button>
          </CollapsibleTrigger>
          <CollapsibleContent>
            {expanded && row ? (
              <ApprovalDetail
                row={row}
                busy={deciding}
                decide={(_id, decision) => decide(decision)}
                revision={retry}
                readOnly={Boolean(step.inherited)}
                defaultExpanded
                onResolved={setDecided}
              />
            ) : statusError ? (
              <div className="flex flex-wrap items-center gap-2 p-3" role="alert">
                <span>{statusError}</span>
                <Button variant="outline" size="sm" onClick={() => setRetry((value) => value + 1)}>
                  {t("Retry details")}
                </Button>
              </div>
            ) : (
              <p className="p-3 text-muted-foreground">{t("Loading approval details…")}</p>
            )}
          </CollapsibleContent>
        </Collapsible>
      ) : null}
    </div>
  );
}

// llmErrorKindMeta maps the structured llm_error kind to a calm badge. Red is
// reserved for unrecoverable auth/billing failures with no failover target;
// everything else (rate limit, timeout, failover, upstream) stays amber.
const llmErrorKindMeta: Record<string, { label: string; fatal: boolean }> = {
  quota_exhausted: { label: "Quota", fatal: true },
  rate_limited: { label: "Rate limit", fatal: false },
  auth_error: { label: "Auth", fatal: true },
  timeout: { label: "Timeout", fatal: false },
  bad_request: { label: "Bad request", fatal: false },
  upstream_error: { label: "Provider error", fatal: false },
};

// LLMErrorCard renders a structured provider failure (metadata.llm_error) as a
// compact status row instead of the raw red JSON blob: kind badge, plain-English
// summary, failover/reset hints, and a collapsed Details view of the raw error.
function LLMErrorCard({ step, count }: { step: Activity; count: number }) {
  const info = step.metadata?.llm_error;
  const [open, setOpen] = React.useState(false);
  if (!info) return null;
  const meta = llmErrorKindMeta[info.kind] ?? { label: info.kind || "Error", fatal: false };
  const fatal = meta.fatal && !info.failover_to;
  const tone = fatal
    ? "border-red-400/50 bg-red-50/40 dark:bg-red-950/15"
    : "border-amber-400/50 bg-amber-50/40 dark:bg-amber-950/15";
  const badge = fatal
    ? "bg-red-100 text-red-700 dark:bg-red-900/40 dark:text-red-400"
    : "bg-amber-100 text-amber-700 dark:bg-amber-900/40 dark:text-amber-400";
  const iconTone = fatal ? "text-red-500" : "text-amber-500";
  const who = [info.profile_name, info.model].filter(Boolean).join(" · ");
  const reset = info.reset_at ? new Date(info.reset_at) : null;
  const resetLabel =
    reset && !Number.isNaN(reset.getTime())
      ? reset.toLocaleString(intlLocale, {
          month: "short",
          day: "numeric",
          hour: "2-digit",
          minute: "2-digit",
          hour12: false,
        })
      : info.reset_at;
  return (
    <div className={"my-2 rounded-lg border p-3 text-xs " + tone}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-2">
          <Flag className={"mt-0.5 h-3.5 w-3.5 shrink-0 " + iconTone} />
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge variant="secondary" className={badge}>
                {t(meta.label)}
              </Badge>
              {count > 1 && <Badge variant="outline">×{count}</Badge>}
              {who && <span className="text-muted-foreground">{who}</span>}
            </div>
            <p className="break-words">{info.summary || step.summary}</p>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-muted-foreground">
              {info.failover_to && (
                <span className="inline-flex items-center gap-1">
                  <ArrowRightLeft className="h-3 w-3" />
                  {t("Switched to {target}", { target: info.failover_to })}
                </span>
              )}
              {!info.failover_to && resetLabel && (
                <span className="inline-flex items-center gap-1">
                  <Clock className="h-3 w-3" />
                  {t("Resets at {time}", { time: resetLabel })}
                </span>
              )}
              {!info.failover_to && !resetLabel && (info.retry_after_s ?? 0) > 0 && (
                <span className="inline-flex items-center gap-1">
                  <RefreshCw className="h-3 w-3" />
                  {t("Retrying in {seconds}s", { seconds: info.retry_after_s ?? 0 })}
                </span>
              )}
            </div>
          </div>
        </div>
        {info.raw && (
          <Collapsible open={open} onOpenChange={setOpen}>
            <CollapsibleTrigger asChild>
              <Button variant="ghost" size="sm" className="h-6 shrink-0 px-2 text-xs">
                {open ? <ChevronDown data-icon="inline-start" /> : <ChevronRight data-icon="inline-start" />}
                {t("Details")}
              </Button>
            </CollapsibleTrigger>
            <CollapsibleContent>
              <pre className="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/60 p-2 font-mono text-[11px] leading-relaxed">
                {info.raw}
              </pre>
            </CollapsibleContent>
          </Collapsible>
        )}
      </div>
    </div>
  );
}

// OperatorPromptCard renders an ask_operator request inline: the agent's question,
// an optional reply field, and Accept/Proceed/Decline quick actions. Replies go
// through the existing worker-message endpoint (the same path as the session's
// composer), which resumes the paused intent. A later user reply on the same
// intent marks the prompt resolved, so a refresh never re-shows stale buttons.
function OperatorPromptCard({
  step,
  reply,
  taskId,
  getDetail,
}: {
  step: Activity;
  reply?: Activity;
  taskId?: string;
  getDetail: (seq: number) => Promise<string>;
}) {
  const prompt = step.metadata?.operator_prompt;
  const question =
    typeof prompt === "object" && prompt?.question
      ? prompt.question
      : step.summary.replace(/^OPERATOR INPUT REQUESTED:\s*/, "").replace(/\s*\(this intent is pausing.*$/, "");
  const [text, setText] = React.useState("");
  const [sending, setSending] = React.useState<"" | "accept" | "proceed" | "decline">("");
  const [sent, setSent] = React.useState(false);
  const [attachments, setAttachments] = React.useState<MsgAttachment[]>([]);
  const requestIdRef = React.useRef<string>("");
  const answered = !!reply || sent;

  React.useEffect(() => {
    let live = true;
    getDetail(step.seq)
      .then((raw) => {
        if (!live || !raw) return;
        const { attachments: atts } = parseUserBody(raw);
        if (atts.length) setAttachments(atts);
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [step.seq, getDetail]);

  const presets = {
    accept: t("Accepted — please proceed."),
    proceed: t("Proceed."),
    decline: t("Declined."),
  } as const;

  async function respond(kind: "accept" | "proceed" | "decline") {
    const intentId = step.intent_id;
    if (!taskId || !intentId || step.inherited || answered || sending) return;
    const custom = text.trim();
    const message = custom
      ? kind === "decline"
        ? t("Declined: {reason}", { reason: custom })
        : custom
      : presets[kind];
    if (!requestIdRef.current) {
      requestIdRef.current = `op-${step.seq}-${globalThis.crypto?.randomUUID?.() ?? Math.random().toString(36).slice(2)}`;
    }
    setSending(kind);
    try {
      await api.sendWorkerMessage(taskId, intentId, message, requestIdRef.current);
      setSent(true);
      toast.success(t("Reply sent to Worker #{id}; execution resumed", { id: intentId }));
    } catch (e) {
      toast.error(t("Send failed: {error}", { error: (e as Error).message || t("please retry later") }));
    } finally {
      setSending("");
    }
  }

  return (
    <div className="my-2 rounded-lg border border-sky-400/50 bg-sky-50/40 p-3 text-xs dark:bg-sky-950/15">
      <div className="flex items-start gap-2">
        <MessageSquare className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-600 dark:text-sky-400" />
        <div className="min-w-0 flex-1 space-y-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-medium text-sky-700 dark:text-sky-400">{t("Operator input requested")}</span>
            {step.intent_id && <span className="text-muted-foreground">#{step.intent_id}</span>}
            {answered && (
              <Badge
                variant="secondary"
                className="bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-400"
              >
                {t("Replied")}
              </Badge>
            )}
          </div>
          <div className="break-words">
            <Markdown text={question} />
          </div>
          {attachments.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {attachments.map((a) => (
                <div
                  key={a.path}
                  className="flex min-w-0 max-w-full items-center gap-1.5 rounded-md border bg-card px-2 py-1 text-xs"
                  title={a.path}
                >
                  <PaperclipIcon className="size-3 shrink-0 text-primary" />
                  <span className="max-w-[180px] truncate font-medium">{a.name}</span>
                  <span className="shrink-0 text-muted-foreground">{formatBytes(a.size)}</span>
                </div>
              ))}
            </div>
          )}
          {reply && (
            <p className="rounded-md bg-muted/60 px-2 py-1 text-muted-foreground">
              <span className="font-medium text-foreground">{t("Your reply: ")}</span>
              {reply.summary}
            </p>
          )}
          {!answered && (
            <div className="space-y-2">
              <Textarea
                value={text}
                onChange={(e) => setText(e.target.value)}
                placeholder={t(
                  "Reply to the agent — answer, instructions, credentials, or a rejection reason (optional)",
                )}
                rows={2}
                className="text-xs"
              />
              <div className="flex flex-wrap gap-1.5">
                <Button
                  size="sm"
                  className="h-7 px-2.5 text-xs"
                  disabled={!!sending || !taskId}
                  onClick={() => void respond("accept")}
                >
                  {sending === "accept" ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <CheckIcon className="h-3 w-3" />
                  )}
                  {t("Accept")}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  className="h-7 px-2.5 text-xs"
                  disabled={!!sending || !taskId}
                  onClick={() => void respond("proceed")}
                >
                  {sending === "proceed" ? <Loader2 className="h-3 w-3 animate-spin" /> : <Send className="h-3 w-3" />}
                  {t("Proceed")}
                </Button>
                <Button
                  size="sm"
                  variant="destructive"
                  className="h-7 px-2.5 text-xs"
                  disabled={!!sending || !taskId}
                  onClick={() => void respond("decline")}
                >
                  {sending === "decline" ? <Loader2 className="h-3 w-3 animate-spin" /> : <XIcon className="h-3 w-3" />}
                  {t("Decline")}
                </Button>
              </div>
              {!taskId && (
                <p className="text-muted-foreground">{t("Replies are only available inside a task session.")}</p>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// runInterruptionTone maps cause/terminal_state onto the card severity: slate
// for deliberate stops (shutdown, operator pause, planner kill), amber for
// timeouts and budget caps, red only for unexpected failures.
function runInterruptionTone(info: RunInterruptionInfo): { tone: string; badge: string; icon: string } {
  const cause = info.cause ?? "";
  const fatal =
    info.terminal_state === "error" ||
    cause === "worker_error" ||
    cause === "other" ||
    cause === "canceled_no_cause" ||
    cause === "task_deleted" ||
    cause === "blocking_limit" ||
    cause === "prompt_too_long";
  const warn =
    !fatal &&
    (info.terminal_state === "timeout" ||
      info.terminal_state === "max_turns" ||
      cause === "task_timeout" ||
      cause === "run_hard_timeout" ||
      cause === "deadline_exceeded" ||
      cause === "turn_cap");
  if (fatal) {
    return {
      tone: "border-red-400/50 bg-red-50/40 dark:bg-red-950/15",
      badge: "bg-red-100 text-red-700 dark:bg-red-900/40 dark:text-red-400",
      icon: "text-red-500",
    };
  }
  if (warn) {
    return {
      tone: "border-amber-400/50 bg-amber-50/40 dark:bg-amber-950/15",
      badge: "bg-amber-100 text-amber-700 dark:bg-amber-900/40 dark:text-amber-400",
      icon: "text-amber-500",
    };
  }
  return {
    tone: "border-slate-400/50 bg-slate-50/40 dark:bg-slate-900/30",
    badge: "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
    icon: "text-slate-500",
  };
}

const runInterruptionCauseLabel: Record<string, string> = {
  shutdown: "Restart",
  paused_by_user: "Paused",
  work_paused_by_user: "Paused",
  paused_by_orchestrator: "Paused",
  chat_paused_with_task: "Paused",
  paused_on_reload: "Paused",
  paused_race_guard: "Paused",
  operator_handoff: "Operator input",
  killed_by_planner: "Stopped",
  task_deleted: "Deleted",
  goal_met: "Completed",
  work_claim_lost: "Claim lost",
  work_finished: "Finished",
  chat_stopped_by_user: "Stopped",
  chat_turn_finished: "Finished",
  settle_drain_timeout: "Timeout",
  task_timeout: "Timeout",
  run_hard_timeout: "Timeout",
  deadline_exceeded: "Timeout",
  timeout: "Timeout",
  turn_cap: "Turn cap",
  max_turns: "Turn cap",
  worker_error: "Error",
  context_canceled: "Interrupted",
  canceled_no_cause: "Interrupted",
};

function fmtDurationS(s: number): string {
  if (s < 60) return s.toFixed(1) + "s";
  const m = Math.floor(s / 60);
  const r = Math.round(s - m * 60);
  return m >= 60 ? `${Math.floor(m / 60)}h ${m % 60}m` : `${m}m ${r}s`;
}

// RunInterruptionCard renders a run's terminal state (metadata.run_interruption,
// or the legacy "(run interrupted: ...)" markdown for older rows) as a compact
// status card: cause badge, one-line summary, duration/turns/auto-resume chips,
// and a collapsed Details view with the full structured payload.
function RunInterruptionCard({
  step,
  count,
  getDetail,
}: {
  step: Activity;
  count: number;
  getDetail: (seq: number) => Promise<string>;
}) {
  const metaInfo = step.metadata?.run_interruption;
  // undefined = still fetching legacy detail, null = unparseable (show raw).
  const [legacy, setLegacy] = React.useState<RunInterruptionInfo | null | undefined>(metaInfo ? null : undefined);
  const [rawDetail, setRawDetail] = React.useState("");
  const [open, setOpen] = React.useState(false);

  React.useEffect(() => {
    if (metaInfo) return;
    let live = true;
    getDetail(step.seq)
      .then((raw) => {
        if (!live) return;
        setRawDetail(raw);
        setLegacy(parseLegacyInterruption(step.summary, raw));
      })
      .catch(() => {
        if (live) setLegacy(null);
      });
    return () => {
      live = false;
    };
  }, [step.seq, step.summary, getDetail, metaInfo]);

  const info = metaInfo ?? (legacy === undefined ? undefined : (legacy ?? undefined));
  const parseFailed = !metaInfo && legacy === null;
  const { tone, badge, icon } = info
    ? runInterruptionTone(info)
    : {
        tone: "border-slate-400/50 bg-slate-50/40 dark:bg-slate-900/30",
        badge: "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
        icon: "text-slate-500",
      };
  const causeLabel = info
    ? (runInterruptionCauseLabel[info.cause ?? ""] ??
      runInterruptionCauseLabel[info.terminal_state] ??
      info.cause ??
      info.terminal_state)
    : t("Interrupted");
  const summary = info?.summary ?? step.summary;

  return (
    <div className={"ops-interrupt my-1.5 rounded-md border px-2 py-1.5 text-xs " + tone}>
      <div className="flex min-w-0 items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <CircleStop className={"h-3.5 w-3.5 shrink-0 " + icon} />
          <Badge variant="secondary" className={badge}>
            {t(causeLabel)}
          </Badge>
          {count > 1 && <Badge variant="outline">×{count}</Badge>}
          <p className="min-w-0 truncate text-muted-foreground">{summary}</p>
        </div>
        {info && (
          <Collapsible open={open} onOpenChange={setOpen}>
            <CollapsibleTrigger asChild>
              <Button variant="ghost" size="sm" className="h-6 shrink-0 px-2 text-xs">
                {open ? <ChevronDown data-icon="inline-start" /> : <ChevronRight data-icon="inline-start" />}
                {t("Details")}
              </Button>
            </CollapsibleTrigger>
            <CollapsibleContent>
              <dl className="mt-1 space-y-1 rounded bg-muted/60 p-2 font-mono text-[11px] leading-relaxed">
                <div className="flex gap-2">
                  <dt className="w-28 shrink-0 text-muted-foreground">terminal_state</dt>
                  <dd className="break-all">{info.terminal_state}</dd>
                </div>
                {info.cause && (
                  <div className="flex gap-2">
                    <dt className="w-28 shrink-0 text-muted-foreground">cause</dt>
                    <dd className="break-all">{info.cause}</dd>
                  </div>
                )}
                {info.stage && info.stage !== "unknown" && (
                  <div className="flex gap-2">
                    <dt className="w-28 shrink-0 text-muted-foreground">stage</dt>
                    <dd>{info.stage}</dd>
                  </div>
                )}
                {info.tokens && (
                  <div className="flex gap-2">
                    <dt className="w-28 shrink-0 text-muted-foreground">tokens</dt>
                    <dd>
                      in {info.tokens.input} / out {info.tokens.output} / cache r {info.tokens.cache_read} / cache w{" "}
                      {info.tokens.cache_write}
                    </dd>
                  </div>
                )}
                {info.last_tool && (
                  <div className="flex gap-2">
                    <dt className="w-28 shrink-0 text-muted-foreground">last_tool</dt>
                    <dd className="break-all">
                      {info.last_tool.name} ({info.last_tool.status})
                    </dd>
                  </div>
                )}
                {info.underlying_error && (
                  <div className="flex gap-2">
                    <dt className="w-28 shrink-0 text-muted-foreground">underlying_error</dt>
                    <dd className="break-all">{info.underlying_error}</dd>
                  </div>
                )}
              </dl>
            </CollapsibleContent>
          </Collapsible>
        )}
        {parseFailed && rawDetail && (
          <Collapsible open={open} onOpenChange={setOpen}>
            <CollapsibleTrigger asChild>
              <Button variant="ghost" size="sm" className="h-6 shrink-0 px-2 text-xs">
                {open ? <ChevronDown data-icon="inline-start" /> : <ChevronRight data-icon="inline-start" />}
                {t("Details")}
              </Button>
            </CollapsibleTrigger>
            <CollapsibleContent>
              <pre className="mt-1 max-h-56 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/60 p-2 font-mono text-[11px] leading-relaxed">
                {rawDetail}
              </pre>
            </CollapsibleContent>
          </Collapsible>
        )}
      </div>
    </div>
  );
}

// ToolBlock renders ONE tool call: the command and its result bound into a single
// row (collapsed shows the command + a status/result preview; expand shows the
// full input AND output together). Lazy-loads both details on expand.
function ToolBlock({
  group,
  getDetail,
  showWorker,
  focused = false,
}: {
  group: Extract<Group, { type: "tool" }>;
  getDetail: (seq: number) => Promise<string>;
  showWorker?: boolean;
  focused?: boolean;
}) {
  const [open, setOpen] = React.useState(focused);
  const targetRef = React.useRef<HTMLElement>(null);
  const [detail, setDetail] = React.useState<{ text: string; bashExit127: boolean } | null>(null);
  // what we last loaded, keyed by the underlying step seqs. When the tool result
  // arrives after we expanded mid-run (command only), this key changes and the
  // effect below re-fetches — so the output shows up instead of being cached out.
  const loadedKey = React.useRef<string | null>(null);
  const { use, result } = group;
  const rawToolName = use?.tool || result?.tool || "";
  const toolName = rawToolName || "Tool";
  const ToolIcon = toolName === "Bash" ? Terminal : Wrench;
  const running = !result;
  const ok = !!result && !result.is_error;
  const statusTone = running
    ? "text-muted-foreground"
    : ok
      ? "text-emerald-600 dark:text-emerald-400"
      : "text-red-600 dark:text-red-400";
  const rawCmd =
    use && use.summary.startsWith(toolName) ? use.summary.slice(toolName.length).trimStart() : (use?.summary ?? "");
  const cmd = toolInputText(toolName, rawCmd);
  const cmdPreview = splitPreview(cmd);
  const statusText = running ? t("Running…") : ok ? t("Done") : t("✕ Failed");

  // key over the seqs we'd load; changes when the result (or command) arrives.
  const detailKey = `${use?.seq ?? ""}:${result?.seq ?? ""}`;
  React.useEffect(() => {
    if (!open || loadedKey.current === detailKey) return;
    let live = true;
    const segs: { label: string; seq: number; command: boolean }[] = [];
    if (use) segs.push({ label: t("Command"), seq: use.seq, command: true });
    if (result) segs.push({ label: t("Output") + (result.is_error ? " ✕" : " ✓"), seq: result.seq, command: false });
    void Promise.all(
      segs.map((x) =>
        getDetail(x.seq)
          .then((d) => d || t("(empty)"))
          .catch(() => t("(failed to load)")),
      ),
    ).then((parts) => {
      if (!live) return;
      const resultText = result ? parts[parts.length - 1] : undefined;
      setDetail({
        text: segs
          .map((x, i) => `[${x.label}]\n${x.command ? toolInputText(toolName, parts[i]) : parts[i]}`)
          .join("\n\n"),
        bashExit127:
          toolName === "Bash" &&
          result?.is_error === true &&
          resultText !== undefined &&
          reportsBashExit127(resultText),
      });
      loadedKey.current = detailKey;
    });
    return () => {
      live = false;
    };
  }, [open, detailKey, use, result, getDetail, toolName]);

  const scrolledRef = React.useRef(false);
  React.useEffect(() => {
    scrolledRef.current = false;
    if (focused) setOpen(true);
  }, [focused]);
  React.useEffect(() => {
    if (!focused || !open || detail === null || scrolledRef.current) return;
    const el = targetRef.current;
    const viewport = el?.closest('[data-slot="scroll-area-viewport"]');
    if (!el || !viewport) return;
    scrolledRef.current = true;
    const center = () => {
      const rect = el.getBoundingClientRect();
      const bounds = viewport.getBoundingClientRect();
      viewport.scrollTop += rect.top + rect.height / 2 - bounds.top - bounds.height / 2;
    };
    // User bubbles load their full text lazily. Allow their initial layout to
    // settle, but stop anchoring immediately if the user interacts or after 2s.
    const observer = new ResizeObserver(center);
    observer.observe(el.parentElement ?? el);
    observer.observe(viewport);
    const stop = () => observer.disconnect();
    viewport.addEventListener("wheel", stop, { passive: true, once: true });
    viewport.addEventListener("touchstart", stop, { passive: true, once: true });
    viewport.addEventListener("pointerdown", stop, { once: true });
    const frame = requestAnimationFrame(center);
    const timer = setTimeout(stop, 2000);
    return () => {
      cancelAnimationFrame(frame);
      clearTimeout(timer);
      stop();
      viewport.removeEventListener("wheel", stop);
      viewport.removeEventListener("touchstart", stop);
      viewport.removeEventListener("pointerdown", stop);
    };
  }, [focused, open, detail]);

  function toggle() {
    setOpen((o) => !o);
  }

  return (
    <section
      ref={targetRef}
      aria-label={focused ? t("Focused tool call #{seq}", { seq: use?.seq ?? "" }) : undefined}
      className={"ops-tool text-xs" + (open ? " ops-tool-open" : "") + (focused ? " ops-tool-focused" : "")}
    >
      <div className="ops-tool-row flex w-full items-start gap-2 px-2 py-1.5">
        <button type="button" onClick={toggle} className="mt-0.5 text-muted-foreground" aria-expanded={open}>
          {open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
        </button>
        <ToolIcon className={"mt-0.5 size-3.5 shrink-0 " + (running ? "text-sky-600 dark:text-sky-400" : statusTone)} />
        {showWorker && <span className={chip(group.worker)}>{group.worker}</span>}
        <span className="ops-tool-name shrink-0 font-mono font-semibold text-cyan-700 dark:text-cyan-300">
          {rawToolName || t("Tool")}
        </span>
        <span
          className={"ml-auto shrink-0 rounded-sm border px-1.5 py-0.5 font-mono text-[10px] font-medium " + statusTone}
        >
          {statusText}
        </span>
        {cmd && <CopyButton text={cmd} label="" size="icon-xs" variant="ghost" className="size-6" />}
      </div>
      {cmd && (
        <pre className="ops-code mx-2 mb-1.5 max-h-32 overflow-auto whitespace-pre-wrap break-words p-2 font-mono text-[11px] leading-relaxed">
          {open ? cmd : cmdPreview.preview}
        </pre>
      )}
      {cmdPreview.truncated && !open && (
        <button
          type="button"
          onClick={toggle}
          className="mb-1.5 ml-2 text-[11px] text-muted-foreground hover:text-foreground"
        >
          {t("Show more")}
        </button>
      )}
      {open && detail?.bashExit127 && (
        <p className="ops-tool-note ml-7 mb-1 text-muted-foreground" role="status">
          {t("Bash reported exit code 127. Check whether the command or its interpreter is available in this runtime.")}
        </p>
      )}
      {open && (
        <pre className="ops-code mx-2 mb-1.5 max-h-72 overflow-auto whitespace-pre-wrap break-words p-2.5 font-mono text-[11px] leading-relaxed">
          {detail?.text ?? t("Loading…")}
        </pre>
      )}
    </section>
  );
}

// MessageBlock renders a coalesced agent message (merged streaming text/thinking/
// result fragments into one block) so the conversation reads as messages, not rows.
function MessageBlock({
  group,
  getDetail,
  showWorker,
}: {
  group: Extract<Group, { type: "msg" }>;
  getDetail: (seq: number) => Promise<string>;
  showWorker?: boolean;
}) {
  const [open, setOpen] = React.useState(false);
  const [detailSteps, setDetailSteps] = React.useState<MessageDetailStep[] | null>(null);
  // like ToolBlock: keyed by the group's step seqs so streamed steps arriving
  // after an early expand re-fetch instead of being cached out.
  const loadedKey = React.useRef<string | null>(null);
  const hasThinking = group.steps.some((s) => s.kind === "thinking");
  const isError = group.steps.some((s) => s.is_error);
  const body = assembleMessageBody(group.steps);
  const preview = splitPreview(body);
  const detailRuns = detailSteps ? mergeMessageRuns(detailSteps) : null;
  const copyText = detailRuns
    ? detailRuns
        .map((r) => r.text)
        .filter(Boolean)
        .join("\n\n")
    : body;
  const Icon = isError ? Flag : MessageSquare;
  const tone = isError ? "text-red-600 dark:text-red-400" : "text-foreground";

  const detailKey = group.steps.map((s) => s.seq).join(",");
  React.useEffect(() => {
    if (!open) return;
    if (loadedKey.current === detailKey) return;
    setDetailSteps(null);
    let live = true;
    void Promise.all(
      group.steps.map((s) =>
        getDetail(s.seq)
          .then((d) => d || s.summary || "")
          .catch(() => s.summary || ""),
      ),
    ).then((parts) => {
      if (!live) return;
      setDetailSteps(
        group.steps.map((s, i) => ({
          kind: s.kind,
          text: parts[i] ?? "",
          metadata: s.metadata,
        })),
      );
      loadedKey.current = detailKey;
    });
    return () => {
      live = false;
    };
  }, [open, detailKey, group.steps, getDetail]);

  function toggle() {
    setOpen((o) => !o);
  }

  return (
    <div className="ops-msg text-xs">
      <div className="flex w-full items-start gap-2 px-2 py-1.5">
        <button
          type="button"
          onClick={toggle}
          className="ops-msg-toggle flex min-w-0 flex-1 items-start gap-2 text-left"
        >
          <span className="mt-0.5 text-muted-foreground">
            {open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
          </span>
          <Icon className={"mt-0.5 size-3.5 shrink-0 " + tone} />
          {showWorker && <span className={chip(group.worker)}>{group.worker}</span>}
          <span className={"min-w-0 flex-1 whitespace-pre-wrap break-words leading-relaxed " + tone}>
            {preview.preview}
            {hasThinking && <span className="ml-1 font-mono text-[10px] text-muted-foreground">{t("Thinking")}</span>}
          </span>
        </button>
        <CopyButton text={copyText} label="" size="icon-xs" variant="ghost" className="mt-0.5 size-6 shrink-0" />
      </div>
      {preview.truncated && !open && (
        <button
          type="button"
          onClick={toggle}
          className="mb-1 ml-7 text-[11px] text-muted-foreground hover:text-foreground"
        >
          {t("Show more")}
        </button>
      )}
      {open && (
        <div className="ml-7 mb-1.5 max-h-72 min-w-0 overflow-auto">
          {detailSteps === null ? (
            <span className="text-muted-foreground">{t("Loading…")}</span>
          ) : (
            detailRuns?.map((run, i) =>
              run.thinking ? (
                <div key={i} className="mb-1.5">
                  <div className="mb-0.5 text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
                    {kindLabel("thinking")}
                  </div>
                  <pre className="ops-code m-0 whitespace-pre-wrap break-words rounded-sm p-2 font-mono text-[11px] leading-relaxed">
                    {run.text}
                  </pre>
                </div>
              ) : (
                <div key={i} className="mb-1.5 min-w-0">
                  <Markdown text={run.text} />
                </div>
              ),
            )
          )}
        </div>
      )}
    </div>
  );
}

type MsgAttachment = { name: string; path: string; size: number };

// parseUserBody splits a user turn's body into text + attachments. The backend stores
// Detail as JSON {text, attachments} when files were uploaded, else plain text — so we
// parse defensively and fall back to treating the whole body as text. An ask_operator
// request that names hosts outside the task goal also carries target_derived_hosts (F12).
function parseUserBody(body: string): { text: string; attachments: MsgAttachment[]; targetDerivedHosts?: string[] } {
  if (body.startsWith("{")) {
    try {
      const p = JSON.parse(body);
      if (p && Array.isArray(p.attachments)) {
        const hosts = Array.isArray(p.target_derived_hosts) ? (p.target_derived_hosts as string[]) : undefined;
        return {
          text: typeof p.text === "string" ? p.text : "",
          attachments: p.attachments,
          targetDerivedHosts: hosts,
        };
      }
    } catch {
      /* plain text that merely starts with "{" */
    }
  }
  return { text: body, attachments: [] };
}

// UserRow renders a right-aligned chat bubble: either a human turn (the message you
// sent the main agent) or, in a worker session, the LLM-generated intent that leads
// it (intent=true) — same bubble, but a target icon instead of the human avatar.
// summary is a truncated first line, so the full message is pulled from the detail
// and shown in full (bubble is whitespace-pre-wrap, so long/multi-line text wraps).
function UserRow({
  step,
  intent,
  getDetail,
}: {
  step: Activity;
  intent?: boolean;
  getDetail: (seq: number) => Promise<string>;
}) {
  const Icon = intent ? CrosshairIcon : UserIcon;
  const [ref, inView] = useInView();
  // Optimistic echoes carry their detail inline; persisted rows lazy-load it on scroll.
  const inline = step.detail && step.detail.length > 0 ? step.detail : null;
  const [full, setFull] = React.useState<string | null>(inline);
  React.useEffect(() => {
    if (inline) return; // already have the body (optimistic echo)
    if (!inView) return; // fetch the full message only when the bubble nears view
    let live = true;
    getDetail(step.seq)
      .then((d) => {
        if (live) setFull(d || step.summary);
      })
      .catch(() => {
        if (live) setFull(step.summary);
      });
    return () => {
      live = false;
    };
  }, [inView, step.seq, getDetail, step.summary, inline]);
  const { text, attachments, targetDerivedHosts } = parseUserBody(full ?? step.summary);
  return (
    <div ref={ref} className="ops-user-row mt-4 mb-3 flex min-w-0 justify-end gap-2.5">
      <div className="flex min-w-0 max-w-[88%] flex-col items-end gap-1.5">
        {targetDerivedHosts && targetDerivedHosts.length > 0 && (
          <span
            className="ops-warning rounded-sm border px-2 py-0.5 font-mono text-[11px] [overflow-wrap:anywhere]"
            title={t("This request names hosts that are not in the task goal; they may come from target content.")}
          >
            {t("Contains target-derived text: {hosts}", { hosts: targetDerivedHosts.join(", ") })}
          </span>
        )}
        {attachments.length > 0 && (
          <div className="flex min-w-0 max-w-full flex-wrap justify-end gap-1.5">
            {attachments.map((a) => (
              <div
                key={a.path}
                className="ops-attachment flex min-w-0 max-w-full items-center gap-1.5 rounded-sm border px-2 py-1 text-xs"
                title={a.path}
              >
                <PaperclipIcon className="size-3 shrink-0 text-primary" />
                <span className="max-w-[180px] truncate font-medium">{a.name}</span>
                <span className="shrink-0 font-mono text-muted-foreground">{formatBytes(a.size)}</span>
              </div>
            ))}
          </div>
        )}
        {text && (
          <div className="flex min-w-0 max-w-full items-start gap-2">
            <div
              className={
                "ops-user-bubble min-w-0 max-w-full flex-1 whitespace-pre-wrap px-3.5 py-2 text-sm [overflow-wrap:anywhere]" +
                (intent ? " ops-intent-bubble" : "")
              }
            >
              {text}
            </div>
            <CopyButton text={text} label="" size="icon-xs" variant="ghost" className="mt-0.5 size-6 shrink-0" />
          </div>
        )}
        <ActivityTime ts={step.ts} />
      </div>
      <div className="ops-avatar mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-sm border">
        <Icon className="size-3.5 text-primary" />
      </div>
    </div>
  );
}

// AnswerBlock renders the agent's FINAL answer (kind="result") in full — never
// collapsed. The summary is a truncated first line, so the full text is pulled
// from the detail and shown inline.
function AnswerBlock({ step, getDetail }: { step: Activity; getDetail: (seq: number) => Promise<string> }) {
  const [ref, inView] = useInView();
  const [full, setFull] = React.useState<string | null>(null);
  React.useEffect(() => {
    if (!inView) return; // fetch the full answer only when it nears view
    let live = true;
    getDetail(step.seq)
      .then((d) => {
        if (live) setFull(d || step.summary);
      })
      .catch(() => {
        if (live) setFull(step.summary);
      });
    return () => {
      live = false;
    };
  }, [inView, step.seq, getDetail, step.summary]);
  return (
    <div ref={ref} className="ops-answer mb-3 mt-2 flex min-w-0 flex-col gap-1.5">
      <div className="flex min-w-0 items-start gap-2">
        <div
          className={
            "ops-answer-body min-w-0 flex-1 break-words px-3 py-2.5 text-sm " +
            (step.is_error ? "text-red-600 dark:text-red-400" : "")
          }
        >
          {step.is_error ? (
            <span className="whitespace-pre-wrap">{full ?? step.summary}</span>
          ) : (
            <Markdown text={full ?? step.summary} />
          )}
        </div>
        <CopyButton
          text={full ?? step.summary}
          label=""
          size="icon-xs"
          variant="ghost"
          className="mt-1 size-6 shrink-0"
        />
      </div>
      <ActivityTime ts={step.ts} />
    </div>
  );
}

// ExecView renders an agent execution replay (planner / worker / main agent) in
// the compact, grouped, expand-to-detail format — thinking, tool calls/results,
// and (for the main agent) the human turns. Worker lane chips show only when the
// view actually mixes agents.
function ExecView({
  activity,
  taskId,
  chat,
  fetchDetail,
  focusedSeq,
}: {
  activity: Activity[];
  taskId?: string;
  chat?: boolean;
  fetchDetail?: (seq: number) => Promise<string>;
  focusedSeq?: number;
}) {
  const showWorker = new Set(activity.map((a) => a.worker)).size > 1;
  // default detail fetcher: the task-scoped activity endpoint. The chat page passes
  // its own (conversation-scoped) fetcher instead.
  const getDetail = React.useCallback(
    (seq: number) => (fetchDetail ? fetchDetail(seq) : api.activityDetail(seq, taskId).then((r) => r.detail ?? "")),
    [fetchDetail, taskId],
  );
  return (
    <div className="ops-exec flex flex-col">
      {groupSteps(activity, !!chat).map((g) =>
        g.type === "round" ? (
          <div
            key={"r" + g.key}
            className="ops-round my-3 flex items-center gap-2 font-mono text-[10px] font-medium text-muted-foreground"
          >
            <span className="ops-round-line h-px flex-1" />
            <span className="ops-round-label">{g.label}</span>
            <span className="ops-round-line h-px flex-1" />
          </div>
        ) : g.type === "user" ? (
          <UserRow key={"u" + g.key} step={g.step} intent={g.intent} getDetail={getDetail} />
        ) : g.type === "answer" ? (
          <AnswerBlock key={"a" + g.key} step={g.step} getDetail={getDetail} />
        ) : g.type === "tool" ? (
          <ToolBlock
            key={"t" + g.key}
            group={g}
            getDetail={getDetail}
            showWorker={showWorker}
            focused={focusedSeq != null && g.use?.seq === focusedSeq}
          />
        ) : g.type === "intercept" ? (
          <InterceptCard key={"ic" + g.key} step={g.step} getDetail={getDetail} />
        ) : g.type === "llm_error" ? (
          <LLMErrorCard key={"le" + g.key} step={g.step} count={g.count} />
        ) : g.type === "operator_prompt" ? (
          <OperatorPromptCard key={"op" + g.key} step={g.step} reply={g.reply} taskId={taskId} getDetail={getDetail} />
        ) : g.type === "run_interruption" ? (
          <RunInterruptionCard key={"ri" + g.key} step={g.step} count={g.count} getDetail={getDetail} />
        ) : (
          <MessageBlock key={"m" + g.key} group={g} getDetail={getDetail} showWorker={showWorker} />
        ),
      )}
    </div>
  );
}

// Transcript renders a session's activity as a compact grouped execution replay:
// human turns, thinking, tool calls (command+result paired), and messages — for
// the main agent (interactive) and worker/planner (read-only) alike.
export function Transcript({
  activity,
  live,
  taskId,
  chat,
  fetchDetail,
  focusedSeq,
}: {
  activity: Activity[];
  live?: boolean;
  taskId?: string;
  chat?: boolean;
  fetchDetail?: (seq: number) => Promise<string>;
  focusedSeq?: number;
}) {
  const transcriptRef = React.useRef<HTMLDivElement>(null);
  const [focusPadding, setFocusPadding] = React.useState(0);
  React.useLayoutEffect(() => {
    if (focusedSeq == null) {
      setFocusPadding(0);
      return;
    }
    const viewport = transcriptRef.current?.closest('[data-slot="scroll-area-viewport"]');
    if (!viewport) return;
    const measure = () => setFocusPadding(viewport.clientHeight / 2);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(viewport);
    return () => observer.disconnect();
  }, [focusedSeq]);
  return (
    <div
      ref={transcriptRef}
      className="ops-transcript flex flex-col gap-1.5"
      style={focusPadding ? { paddingBlock: focusPadding } : undefined}
    >
      <ExecView activity={activity} taskId={taskId} chat={chat} fetchDetail={fetchDetail} focusedSeq={focusedSeq} />
      {live && (
        <div className="ops-live flex items-center gap-2 pl-2 pt-1.5 font-mono text-[11px] text-muted-foreground">
          <span className="ops-live-bars flex gap-1">
            <span className="size-1.5 animate-bounce rounded-full [animation-delay:-0.3s]" />
            <span className="size-1.5 animate-bounce rounded-full [animation-delay:-0.15s]" />
            <span className="size-1.5 animate-bounce rounded-full" />
          </span>
          {t("Live streaming…")}
        </div>
      )}
    </div>
  );
}
