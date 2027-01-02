import { t } from "@/i18n";
import type { Company, Engagement, Finding, Task } from "@/lib/types";

export const SEVERITY_ORDER = ["critical", "high", "medium", "low"] as const;
export type SeverityKey = (typeof SEVERITY_ORDER)[number];

export const TASK_STATUS_ORDER = ["running", "queued", "paused", "done", "failed"] as const;
export type TaskStatusKey = (typeof TASK_STATUS_ORDER)[number] | "other";

export const SEVERITY_BAR_CLASS: Record<SeverityKey, string> = {
  critical: "bg-rose-600",
  high: "bg-red-500",
  medium: "bg-amber-500",
  low: "bg-slate-400",
};

export const TASK_STATUS_BAR_CLASS: Record<TaskStatusKey, string> = {
  running: "bg-blue-500",
  queued: "bg-amber-400",
  paused: "bg-amber-600",
  done: "bg-emerald-500",
  failed: "bg-red-500",
  other: "bg-slate-400",
};

const ATTENTION_FINDING_STATUSES = new Set(["pending", "in_progress", "confirmed"]);
const DAY_MS = 86_400_000;

export type SeverityCounts = Record<SeverityKey, number>;
export type TaskStatusCounts = Record<TaskStatusKey, number>;

export type TimelineStats = {
  phase: "unscheduled" | "upcoming" | "active" | "ended";
  daysToStart: number | null;
  daysToEnd: number | null;
  totalDays: number | null;
  progressPct: number | null;
};

export type EngagementStats = {
  taskCount: number;
  tasks: {
    byStatus: TaskStatusCounts;
    goalsMet: number;
    goalsTotal: number;
    goalPct: number | null;
    inFlight: number;
    tokens: {
      input: number;
      output: number;
      cacheRead: number;
      total: number;
    };
  };
  findings: {
    total: number;
    open: number;
    verified: number;
    bySeverity: SeverityCounts;
    byStatus: Record<string, number>;
  };
  timeline: TimelineStats;
  lastActivityUnix: number | null;
  companyCount: number;
  assetCount: number;
  scopeCount: number;
  hostCount: number;
};

function parseDateOnly(value?: string): number | null {
  if (!value) return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(value);
  if (match) return new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3])).getTime();
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return null;
  const date = new Date(parsed);
  return new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
}

function startOfLocalDay(now: number): number {
  const date = new Date(now);
  return new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
}

function daysBetween(fromDay: number, toDay: number): number {
  return Math.round((toDay - fromDay) / DAY_MS);
}

export function taskStatusBucket(status: string): TaskStatusKey {
  if (status === "failed" || status === "timeout") return "failed";
  if (status === "running" || status === "queued" || status === "paused" || status === "done") return status;
  return "other";
}

export function taskStatusLabel(bucket: TaskStatusKey): string {
  if (bucket === "failed") return t("Failed");
  if (bucket === "other") return t("Created");
  if (bucket === "done") return t("Completed");
  if (bucket === "running") return t("Running");
  if (bucket === "queued") return t("Queued");
  return t("Paused");
}

function computeTimeline(engagement: Engagement, now: number): TimelineStats {
  const today = startOfLocalDay(now);
  const start = parseDateOnly(engagement.starts_on);
  const end = parseDateOnly(engagement.ends_on);

  let phase: TimelineStats["phase"] = "active";
  if (start == null && end == null) phase = "unscheduled";
  else if (start != null && today < start) phase = "upcoming";
  else if (end != null && today > end) phase = "ended";

  const totalDays = start != null && end != null ? Math.max(0, daysBetween(start, end)) : null;
  let progressPct: number | null = null;
  if (start != null && end != null && totalDays != null) {
    if (totalDays === 0) progressPct = today >= end ? 100 : 0;
    else progressPct = Math.max(0, Math.min(100, Math.round((daysBetween(start, today) / totalDays) * 100)));
  }

  return {
    phase,
    daysToStart: start != null ? daysBetween(today, start) : null,
    daysToEnd: end != null ? daysBetween(today, end) : null,
    totalDays,
    progressPct,
  };
}

export function computeEngagementStats(
  engagement: Engagement,
  tasks: readonly Task[],
  findings: readonly Finding[],
  companies: readonly Company[],
  now = Date.now(),
): EngagementStats {
  const memberTasks = tasks.filter((task) => task.engagement_id === engagement.id);
  const taskIDs = new Set(memberTasks.map((task) => String(task.id)));
  const memberFindings = findings.filter((finding) => finding.task_id != null && taskIDs.has(String(finding.task_id)));

  const byStatus: TaskStatusCounts = {
    running: 0,
    queued: 0,
    paused: 0,
    done: 0,
    failed: 0,
    other: 0,
  };
  let goalsMet = 0;
  let goalsTotal = 0;
  let inFlight = 0;
  let inputTokens = 0;
  let outputTokens = 0;
  let cacheReadTokens = 0;
  let lastActivityUnix: number | null = null;

  for (const task of memberTasks) {
    byStatus[taskStatusBucket(task.status)] += 1;
    goalsMet += task.goals_met ?? 0;
    goalsTotal += task.goals_total ?? 0;
    inFlight += task.in_flight ?? 0;
    inputTokens += task.tokens?.input_tokens ?? 0;
    outputTokens += task.tokens?.output_tokens ?? 0;
    cacheReadTokens += task.tokens?.cache_read_tokens ?? 0;
    if (task.last_activity_unix && (lastActivityUnix == null || task.last_activity_unix > lastActivityUnix)) {
      lastActivityUnix = task.last_activity_unix;
    }
  }

  const bySeverity: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  const findingStatusCounts: Record<string, number> = {};
  let openFindings = 0;
  let verifiedFindings = 0;
  for (const finding of memberFindings) {
    if (finding.severity in bySeverity) bySeverity[finding.severity as SeverityKey] += 1;
    findingStatusCounts[finding.status] = (findingStatusCounts[finding.status] ?? 0) + 1;
    if (ATTENTION_FINDING_STATUSES.has(finding.status)) openFindings += 1;
    if (finding.verification_status === "verified") verifiedFindings += 1;
  }

  const companyIDs = new Set(engagement.company_ids);
  const linkedCompanies = companies.filter((company) => companyIDs.has(company.id));
  let assetCount = 0;
  let scopeCount = 0;
  for (const company of linkedCompanies) {
    assetCount += company.asset_count ?? 0;
    scopeCount += company.scope?.length ?? 0;
  }

  return {
    taskCount: memberTasks.length,
    tasks: {
      byStatus,
      goalsMet,
      goalsTotal,
      goalPct: goalsTotal > 0 ? Math.round((goalsMet / goalsTotal) * 100) : null,
      inFlight,
      tokens: {
        input: inputTokens,
        output: outputTokens,
        cacheRead: cacheReadTokens,
        total: inputTokens + outputTokens,
      },
    },
    findings: {
      total: memberFindings.length,
      open: openFindings,
      verified: verifiedFindings,
      bySeverity,
      byStatus: findingStatusCounts,
    },
    timeline: computeTimeline(engagement, now),
    lastActivityUnix,
    companyCount: linkedCompanies.length,
    assetCount,
    scopeCount,
    hostCount: engagement.program_hosts.length,
  };
}

export function timelineLabel(timeline: TimelineStats): string {
  if (timeline.phase === "unscheduled") return t("No dates set");
  if (timeline.phase === "upcoming") {
    const days = timeline.daysToStart ?? 0;
    if (days <= 0) return t("Starts today");
    return days === 1 ? t("Starts in 1 day") : t("Starts in {days} days", { days });
  }
  if (timeline.phase === "ended") {
    const days = Math.abs(timeline.daysToEnd ?? 0);
    if (days <= 0) return t("Ends today");
    return days === 1 ? t("Ended 1 day ago") : t("Ended {days} days ago", { days });
  }
  if (timeline.daysToEnd != null) {
    if (timeline.daysToEnd <= 0) return t("Ends today");
    return timeline.daysToEnd === 1 ? t("1 day left") : t("{count} days left", { count: timeline.daysToEnd });
  }
  return t("Active");
}

export function relativeTime(unixSeconds?: number | null, now = Date.now()): string {
  if (unixSeconds == null || unixSeconds <= 0) return "—";
  const seconds = Math.max(0, Math.floor(now / 1000 - unixSeconds));
  if (seconds < 60) return t("{n}s ago", { n: seconds });
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return t("{n}m ago", { n: minutes });
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return t("{n}h ago", { n: hours });
  return t("{n}d ago", { n: Math.floor(hours / 24) });
}

export function dateRangeText(engagement: Engagement): string {
  if (!engagement.starts_on && !engagement.ends_on) return "—";
  return `${engagement.starts_on ?? "—"} – ${engagement.ends_on ?? "—"}`;
}
