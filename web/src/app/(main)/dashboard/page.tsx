"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  ArrowUpRightIcon,
  BugIcon,
  NetworkIcon,
  ShieldCheckIcon,
  TargetIcon,
  ZapIcon,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { t } from "@/i18n";
import { interceptApprovalHref } from "@/lib/approval-source-link";
import { api } from "@/lib/api";
import { formatTokens } from "@/lib/format";
import { MOCK } from "@/lib/mock/enabled";
import type {
  Activity,
  Agent,
  ConvTokenSummary,
  Finding,
  InterceptPending,
  LLMProfile,
  MCPServer,
  Settings,
  SkillItem,
  Stats,
  Task,
  TokenTotal,
  Tool,
  TrafficExchange,
  UsageStats,
} from "@/lib/types";
import { refreshOnUIEvents, useUIEventsLive } from "@/lib/ui-events";
import { WorkspaceTabs } from "@/components/workspace-tabs";
import { useQueryState } from "@/hooks/use-query-state";
import { cn } from "@/lib/utils";
import { useActiveCompany } from "@/stores/company/company-store";

import { DashboardLayout, DashboardLayoutToolbar, useDashboardLayout } from "./_components/dashboard-layout";
import type { DashboardTab } from "./_components/dashboard-layout-model";
import {
  OperationsFindings,
  OperationsMetric,
  OperationsTasks,
  OperationsTimeline,
  sevenDaySeries,
} from "./_components/operations-panels";

const DASHBOARD_TABS = ["overview", "operations", "costs"] as const;

// ── chart constants ───────────────────────────────────────────────────────────

const dailyTrendConfig = {
  input: { label: t("Input"), color: "#82aace" },
  output: { label: t("Output"), color: "#c6aa81" },
  cacheRead: { label: t("Cache read"), color: "#89ac9e" },
} satisfies ChartConfig;

// ── helpers ──────────────────────────────────────────────────────────────────

function fmtRel(ts?: string | number): string {
  if (!ts) return "—";
  const ms = Date.now() - (typeof ts === "number" ? ts * 1000 : Date.parse(ts as string));
  if (!Number.isFinite(ms)) return "—";
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return t("{n}s ago", { n: s });
  const m = Math.floor(s / 60);
  if (m < 60) return t("{n}m ago", { n: m });
  const h = Math.floor(m / 60);
  if (h < 24) return t("{n}h ago", { n: h });
  return t("{n}d ago", { n: Math.floor(h / 24) });
}

const ASSET_TYPE_LABELS: Record<string, string> = {
  root_domain: t("Root domain"),
  ip: "IP",
  subdomain: t("Subdomain"),
  app: t("App"),
  service: t("Service"),
  endpoint: t("Endpoint"),
};

const ASSET_COLORS: Record<string, string> = {
  root_domain: "bg-blue-500",
  ip: "bg-slate-400",
  subdomain: "bg-stone-500",
  app: "bg-orange-400",
  service: "bg-cyan-500",
  endpoint: "bg-emerald-500",
};

function statusColor(code: number): string {
  if (code < 300) return "text-emerald-500";
  if (code < 400) return "text-blue-400";
  if (code < 500) return "text-amber-400";
  return "text-red-400";
}

function statusBg(code: number): string {
  if (code < 300) return "bg-emerald-500";
  if (code < 400) return "bg-blue-400";
  if (code < 500) return "bg-amber-400";
  return "bg-red-400";
}

/** FNV-1a over displayed task fields — cheap poll signature (skip setState when unchanged). */
function tasksFingerprint(tasks: Task[]): string {
  let h = 2166136261;
  const mix = (s: string) => {
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    h ^= 0xff;
  };
  mix(String(tasks.length));
  for (const t of tasks) {
    mix(t.id);
    mix(t.description);
    mix(t.name ?? "");
    mix(t.status);
    mix(t.engine_mode ?? "");
    mix(String(t.goals_met ?? ""));
    mix(String(t.goals_total ?? ""));
    mix(String(t.in_flight ?? ""));
    mix(String(t.last_activity_unix ?? ""));
    mix(String(t.created_unix ?? ""));
  }
  return (h >>> 0).toString(36);
}

// ── sub-components ────────────────────────────────────────────────────────────

function LiveDot({ className }: { className?: string }) {
  return <span className={cn("inline-block size-1.5 shrink-0 animate-pulse rounded-full bg-blue-400", className)} />;
}

function SectionTitle({
  icon: Icon,
  children,
  sub,
}: {
  icon: React.ElementType;
  children: React.ReactNode;
  sub?: React.ReactNode;
}) {
  return (
    <div className="mb-3 flex items-center justify-between">
      <div className="flex items-center gap-1.5 text-xs font-semibold">
        <Icon className="size-3.5 text-muted-foreground" />
        {children}
      </div>
      {sub && <span className="text-xs text-muted-foreground">{sub}</span>}
    </div>
  );
}

// ── page ─────────────────────────────────────────────────────────────────────

export default function DashboardPage() {
  // The sidebar's company switcher narrows the finding-derived panels to that
  // company (server-side `company` filter). Undefined means all companies.
  const company = useActiveCompany();
  const [tab, setTab] = useQueryState("tab", "overview", DASHBOARD_TABS);
  // data state
  const live = useUIEventsLive();
  const [tasksReady, setTasksReady] = React.useState(false);
  const [findingsReady, setFindingsReady] = React.useState(false);
  const [approvalsReady, setApprovalsReady] = React.useState(false);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [pending, setPending] = React.useState<InterceptPending[]>([]);
  const [activity, setActivity] = React.useState<Activity[]>([]);
  const [tokens, setTokens] = React.useState<TokenTotal | null>(null);
  const [convTokens, setConvTokens] = React.useState<ConvTokenSummary[]>([]);
  const [usageStats, setUsageStats] = React.useState<UsageStats | null>(null);
  const [assetCounts, setAssetCounts] = React.useState<Record<string, number>>({});
  const [traffic, setTraffic] = React.useState<TrafficExchange[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [mcpServers, setMcpServers] = React.useState<MCPServer[]>([]);
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  const [tools, setTools] = React.useState<Tool[]>([]);
  const [llmProfiles, setLLMProfiles] = React.useState<LLMProfile[]>([]);

  // The task list is the most expensive dashboard source. Poll it independently
  // so a large history cannot hold back every other dashboard panel.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    let signature = "";
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const tr = await api.tasks();
        if (!alive) return;
        setTasksReady(true);
        const nextSignature = tasksFingerprint(tr.tasks);
        if (nextSignature !== signature) {
          signature = nextSignature;
          setTasks(tr.tasks);
        }
      } catch {
        /* transient errors — next poll retries */
      } finally {
        loading = false;
      }
    };
    void load();
    const stopPolling = refreshOnUIEvents(["tasks"], load, 5000);
    return () => {
      alive = false;
      stopPolling();
    };
  }, []);

  // The remaining fast sources stay batched so one poll causes a single render.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [findings, stats, settings, pending, activity, tokens, conversationTokens] = await Promise.allSettled([
          api.findings(undefined, company),
          api.stats(),
          api.settings(),
          api.interceptPending(),
          api.activity(undefined, { limit: 30 }),
          api.tokenStats(),
          api.conversationTokens(),
        ]);
        if (!alive) return;
        if (findings.status === "fulfilled") {
          setFindings(findings.value);
          setFindingsReady(true);
        }
        if (pending.status === "fulfilled") {
          setPending(pending.value);
          setApprovalsReady(true);
        }
        if (stats.status === "fulfilled") setStats(stats.value);
        if (settings.status === "fulfilled") setSettings(settings.value);
        if (activity.status === "fulfilled") setActivity(activity.value.items);
        if (tokens.status === "fulfilled") setTokens(tokens.value.total ?? null);
        if (conversationTokens.status === "fulfilled") setConvTokens(conversationTokens.value);
      } catch {
        // Preserve stale data and retry on the next interval.
      } finally {
        loading = false;
      }
    };
    void load();
    const stopPolling = refreshOnUIEvents(["tasks", "findings", "conversations", "approvals"], load, 5000, true);
    return () => {
      alive = false;
      stopPolling();
    };
  }, [company]);

  // slow poll: traffic, assets, system-static (every 15s)
  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const [traf, counts, agentList, mcpList, skillList, toolList, profileList, usage] = await Promise.all([
          api.traffic(0, 50),
          api.assetCounts(),
          api.agents(),
          api.mcpServers(),
          api.skills(),
          api.tools(),
          api.llmProfiles(),
          api.usageStats(365),
        ]);
        if (!alive) return;
        setTraffic(traf.exchanges ?? []);
        setAssetCounts(counts ?? {});
        setAgents(agentList);
        setMcpServers(mcpList);
        setSkills(skillList);
        setTools(toolList);
        setLLMProfiles(profileList);
        setUsageStats(usage);
      } catch {
        /* transient errors */
      }
    };
    void load();
    const stopPolling = refreshOnUIEvents(["assets"], load, 15000, true);
    return () => {
      alive = false;
      stopPolling();
    };
  }, []);

  // ── derived ───────────────────────────────────────────────────────────────

  const tasksByStatus = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const t of tasks) m[t.status] = (m[t.status] ?? 0) + 1;
    return m;
  }, [tasks]);

  const severeFindings = findings.filter(({ severity }) => severity === "critical" || severity === "high");
  const openUrgentCount = severeFindings.filter(
    ({ status }) => status === "pending" || status === "in_progress" || status === "confirmed",
  ).length;
  const taskSeries = tasksReady
    ? sevenDaySeries(tasks.map((task) => (task.created_unix ? task.created_unix * 1000 : Date.parse(task.created_at))))
    : undefined;
  const findingSeries = findingsReady
    ? sevenDaySeries(severeFindings.map((finding) => Date.parse(finding.ts)))
    : undefined;

  const recentActivity = React.useMemo(
    () =>
      [...activity]
        .filter((a) => a.kind !== "usage")
        .sort((a, b) => b.seq - a.seq)
        .slice(0, 6),
    [activity],
  );

  const totalAssets = React.useMemo(() => Object.values(assetCounts).reduce((a, b) => a + b, 0), [assetCounts]);

  // asset type breakdown
  const assetByType = React.useMemo(() => {
    return Object.entries(assetCounts)
      .filter(([, n]) => n > 0)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 8);
  }, [assetCounts]);

  const assetMax = assetByType[0]?.[1] ?? 1;

  // traffic status code breakdown
  const trafficByCodes = React.useMemo(() => {
    const m: Record<number, number> = {};
    for (const e of traffic) {
      const bucket = Math.floor(e.status / 100) * 100;
      m[bucket] = (m[bucket] ?? 0) + 1;
    }
    return Object.entries(m)
      .sort(([a], [b]) => Number(a) - Number(b))
      .map(([code, n]) => ({ code: Number(code), n }));
  }, [traffic]);

  const trafficMax = Math.max(...trafficByCodes.map((x) => x.n), 1);
  const recentTraffic = [...traffic].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 5);

  // system
  const activeProfile = llmProfiles.find((p) => p.is_default);
  const enabledTools = tools.filter((t) => t.enabled);
  const pendingCount = pending.length;

  // ── token stats per LLM profile ──────────────────────────────────────────
  // tasks whose llm_profile_id is null/undefined used the active default profile
  const defaultProfileId = activeProfile ? Number(activeProfile.id) : null;

  // Data source toggle: old = activity (task.tokens + conversations), new = the llm_usage metering ledger.
  const [tokenVersion, setTokenVersion] = React.useState<"old" | "new">("old");
  // selected profile tab: "all" = all; number = specific profile id
  const [tokenTab, setTokenTab] = React.useState<number | null | "all">("all");
  // day range for the daily bar chart
  const [tokenDays, setTokenDays] = React.useState<7 | 30 | 90 | 180 | 365>(30);

  // profile name → id, mapping llm_usage profile_name to the existing profile tabs.
  const profileIdByName = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const p of llmProfiles) m.set(p.name, Number(p.id));
    return m;
  }, [llmProfiles]);

  type Bucket = { input: number; output: number; cacheRead: number; cacheWrite: number; taskCount: number };

  // Old: bucketed by profile (task.tokens from activity + conversation usage).
  const tokenByProfileOld = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    const fold = (key: number | null, inp: number, out: number, cr: number, cw: number, addTask: boolean) => {
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + inp,
        output: prev.output + out,
        cacheRead: prev.cacheRead + cr,
        cacheWrite: prev.cacheWrite + cw,
        taskCount: prev.taskCount + (addTask ? 1 : 0),
      });
    };
    for (const t of tasks) {
      fold(
        t.llm_profile_id ?? defaultProfileId,
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
        t.tokens?.cache_write_tokens ?? 0,
        true,
      );
    }
    for (const c of convTokens) {
      fold(
        c.llm_profile_id ?? defaultProfileId,
        c.input_tokens,
        c.output_tokens,
        c.cache_read_tokens,
        c.cache_write_tokens,
        false,
      );
    }
    return m;
  }, [tasks, convTokens, defaultProfileId]);

  // New: bucketed by profile (from the llm_usage global aggregate, exact per call).
  const tokenByProfileNew = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    for (const p of usageStats?.by_profile ?? []) {
      // No matching profile (renamed/deleted/empty name) → falls into the default bucket, still counted in "All".
      const key = profileIdByName.get(p.profile_name) ?? defaultProfileId;
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + p.input_tokens,
        output: prev.output + p.output_tokens,
        cacheRead: prev.cacheRead + p.cache_read_tokens,
        cacheWrite: prev.cacheWrite + p.cache_write_tokens,
        taskCount: prev.taskCount + p.tasks,
      });
    }
    return m;
  }, [usageStats, profileIdByName, defaultProfileId]);

  const tokenByProfile = tokenVersion === "new" ? tokenByProfileNew : tokenByProfileOld;

  const displayedTokens = React.useMemo(() => {
    if (tokenTab === "all") {
      let input = 0,
        output = 0,
        cacheRead = 0,
        cacheWrite = 0,
        taskCount = 0;
      for (const v of tokenByProfile.values()) {
        input += v.input;
        output += v.output;
        cacheRead += v.cacheRead;
        cacheWrite += v.cacheWrite;
        taskCount += v.taskCount;
      }
      return { input, output, cacheRead, cacheWrite, taskCount };
    }
    const v = tokenByProfile.get(tokenTab as number | null);
    return v
      ? { input: v.input, output: v.output, cacheRead: v.cacheRead, cacheWrite: v.cacheWrite, taskCount: v.taskCount }
      : { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
  }, [tokenTab, tokenByProfile]);

  // Old daily: buckets each task/conversation's total by its creation date (approximate, not real daily spend).
  const dailyTokenDataOld = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    const fold = (date: string, inp: number, out: number, cr: number) => {
      if (date < cutoff) return;
      const prev = m.get(date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(date, { input: prev.input + inp, output: prev.output + out, cacheRead: prev.cacheRead + cr });
    };
    for (const t of tasks) {
      if (tokenTab !== "all" && (t.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
      fold(
        t.created_at.slice(0, 10),
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
      );
    }
    for (const c of convTokens) {
      if (tokenTab !== "all" && (c.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
      fold(c.created_at.slice(0, 10), c.input_tokens, c.output_tokens, c.cache_read_tokens);
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [tasks, convTokens, tokenDays, tokenTab, defaultProfileId]);

  // New daily: real daily spend from llm_usage (ts is the actual call time).
  const dailyTokenDataNew = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    for (const d of usageStats?.daily ?? []) {
      if (d.date < cutoff) continue;
      if (tokenTab !== "all" && (profileIdByName.get(d.profile_name) ?? defaultProfileId) !== tokenTab) continue;
      const prev = m.get(d.date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(d.date, {
        input: prev.input + d.input_tokens,
        output: prev.output + d.output_tokens,
        cacheRead: prev.cacheRead + d.cache_read_tokens,
      });
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [usageStats, tokenDays, tokenTab, profileIdByName, defaultProfileId]);

  const dailyTokenData = tokenVersion === "new" ? dailyTokenDataNew : dailyTokenDataOld;

  const { placements, setPlacements, resetLayout, customizing, setCustomizing } = useDashboardLayout();

  const diagnosticsPanel = (
    <Accordion
      type="multiple"
      defaultValue={["diagnostics"]}
      className="min-w-0 rounded-lg border bg-card px-4 sm:px-5"
    >
      <AccordionItem value="diagnostics">
        <AccordionTrigger className="min-h-12 items-center">{t("Assets and traffic diagnostics")}</AccordionTrigger>
        <AccordionContent className="h-auto pb-4">
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
            {/* Asset distribution */}
            <Card className="p-4">
              <SectionTitle icon={NetworkIcon} sub={t("By type")}>
                {t("Asset distribution")}
              </SectionTitle>

              {assetByType.length === 0 ? (
                <div className="py-6 text-center text-xs text-muted-foreground">{t("No asset data")}</div>
              ) : (
                <div className="flex flex-col gap-2">
                  {assetByType.map(([type, count]) => (
                    <div key={type} className="flex items-center gap-2 text-xs">
                      <span className="w-20 shrink-0 text-xs text-muted-foreground">
                        {ASSET_TYPE_LABELS[type] ?? type}
                      </span>
                      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                        <div
                          className={cn("h-full rounded-full", ASSET_COLORS[type] ?? "bg-slate-400")}
                          style={{ width: `${(count / assetMax) * 100}%` }}
                        />
                      </div>
                      <span className="w-4 text-right tabular-nums">{count}</span>
                    </div>
                  ))}
                </div>
              )}

              <div className="mt-3 border-t pt-3 text-xs text-muted-foreground">
                {t("{count} nodes in total", { count: totalAssets })}
              </div>
            </Card>

            {/* Traffic status codes */}
            <Card className="p-4">
              <SectionTitle icon={ActivityIcon} sub={t("{count} requests", { count: traffic.length })}>
                {t("Traffic status codes")}
              </SectionTitle>

              {/* bar chart */}
              {trafficByCodes.length === 0 ? (
                <div className="py-6 text-center text-xs text-muted-foreground">{t("No traffic data")}</div>
              ) : (
                <>
                  <div className="mb-3 flex items-end gap-2" style={{ height: 52 }}>
                    {trafficByCodes.map(({ code, n }) => (
                      <div key={code} className="flex flex-1 flex-col items-center gap-1">
                        <span className="text-[9px] tabular-nums text-muted-foreground">{n}</span>
                        <div
                          className={cn("w-full min-h-1 rounded-sm", statusBg(code), "opacity-80")}
                          style={{ height: Math.max(4, (n / trafficMax) * 36) }}
                        />
                        <span className={cn("text-[9px] font-mono", statusColor(code))}>{code}</span>
                      </div>
                    ))}
                  </div>

                  <div className="border-t pt-2.5">
                    <div className="mb-1.5 text-xs text-muted-foreground">{t("Recent requests")}</div>
                    <div className="flex flex-col gap-1.5">
                      {recentTraffic.map((e) => (
                        <div key={e.id} className="flex items-center gap-1.5 text-xs">
                          <span
                            className={cn(
                              "shrink-0 rounded border px-1 py-0 font-mono text-[9px]",
                              e.method === "GET"
                                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                                : "border-blue-500/30 bg-blue-500/10 text-blue-400",
                            )}
                          >
                            {e.method}
                          </span>
                          <span className="min-w-0 flex-1 break-all font-mono text-muted-foreground" title={e.url}>
                            {e.host}
                            {e.url.replace(/^https?:\/\/[^/]+/, "")}
                          </span>
                          <span className={cn("shrink-0 font-mono text-[9px]", statusColor(e.status))}>{e.status}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )}
            </Card>

            {/* System status & pending approvals */}
            <Card className="p-4">
              <SectionTitle icon={ShieldCheckIcon}>{t("System status")}</SectionTitle>

              <div className="flex flex-col gap-2">
                <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2">
                  <div className="text-xs text-muted-foreground">{t("LLM config")}</div>
                  <Badge
                    variant="outline"
                    className={cn(
                      "text-xs",
                      stats?.llm_configured
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                        : "border-red-500/30 bg-red-500/10 text-red-400",
                    )}
                  >
                    {stats?.llm_configured ? t("Configured") : t("Not configured")}
                  </Badge>
                </div>

                <div className="rounded-lg border bg-muted/20 px-3 py-2">
                  <div className="flex items-center justify-between">
                    <div className="text-xs text-muted-foreground">{t("Traffic capture")}</div>
                    <Badge
                      variant="outline"
                      className={cn(
                        "text-xs",
                        settings?.traffic_capture
                          ? "border-stone-500/30 bg-stone-500/10 text-stone-400"
                          : "border-amber-500/30 bg-amber-500/10 text-amber-500",
                      )}
                    >
                      {settings?.traffic_capture ? t("On") : t("Off")}
                    </Badge>
                  </div>
                  {settings && !settings.traffic_capture && (
                    <p className="mt-1.5 text-xs leading-relaxed text-amber-500">
                      {t(
                        "Traffic capture is off: findings stay recorded, but captured HTTP traffic is required for provable findings.",
                      )}{" "}
                      <Link href="/system/settings" className="underline">
                        {t("Enable in settings")}
                      </Link>
                    </p>
                  )}
                </div>

                {activeProfile && (
                  <div className="flex items-start justify-between gap-3 rounded-lg border bg-muted/20 px-3 py-2">
                    <div className="shrink-0 text-xs text-muted-foreground">{t("Active model")}</div>
                    <span className="min-w-0 break-all text-right font-mono text-xs">{activeProfile.model}</span>
                  </div>
                )}
              </div>

              {/* pending approvals */}
              {pendingCount > 0 && (
                <div className="mt-3">
                  <div className="mb-1.5 text-xs font-medium text-amber-400">
                    {t("Pending approvals ({count})", { count: pendingCount })}
                  </div>
                  <div className="flex flex-col gap-1.5">
                    {pending.slice(0, 3).map((p) => (
                      <Link
                        key={p.id}
                        href={interceptApprovalHref(p)}
                        className="flex items-center justify-between rounded-lg border border-amber-500/20 bg-amber-500/5 px-2.5 py-2 hover:bg-amber-500/10"
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-medium">{p.tool_name}</div>
                          <div className="text-[9px] text-muted-foreground">{p.agent_name}</div>
                        </div>
                        <ArrowUpRightIcon className="size-3 shrink-0 text-amber-400" />
                      </Link>
                    ))}
                    {pendingCount > 3 && (
                      <Link
                        href="/system/intercept/approvals"
                        className="text-center text-xs text-muted-foreground hover:text-foreground"
                      >
                        {t("{count} more…", { count: pendingCount - 3 })}
                      </Link>
                    )}
                  </div>
                </div>
              )}

              {pendingCount === 0 && (
                <div className="mt-3 rounded-lg border bg-muted/10 px-3 py-3 text-center text-xs text-muted-foreground">
                  <ShieldCheckIcon className="mx-auto mb-1 size-4 text-emerald-500/50" />
                  {t("No pending interception approvals")}
                </div>
              )}
            </Card>
          </div>
        </AccordionContent>
      </AccordionItem>
    </Accordion>
  );

  const modelUsagePanel = (
    <section aria-label={t("Model usage and cache")} className="min-w-0">
      <div className="min-w-0 rounded-lg border bg-card px-4 pb-4 sm:px-5">
        <div className="flex min-h-12 items-center text-sm font-medium">{t("Model usage and cache")}</div>
        <div className="h-auto space-y-4 pb-4">
          <Card>
            <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0 pb-0">
              <div className="flex flex-wrap items-center gap-1.5 text-xs font-semibold">
                <ZapIcon className="size-3.5 text-muted-foreground" />
                {t("LLM token usage")}
                {/* Data source toggle: old = activity stats (includes historical tasks), new = the llm_usage metering ledger (more accurate, only covers data since it was enabled) */}
                <div className="ml-1 flex gap-0.5 rounded-md border bg-muted/30 p-0.5">
                  {(
                    [
                      { v: "old", label: t("Old") },
                      { v: "new", label: t("New") },
                    ] as const
                  ).map(({ v, label }) => (
                    <button
                      type="button"
                      key={v}
                      onClick={() => setTokenVersion(v)}
                      title={
                        v === "new"
                          ? t(
                              "New: from the llm_usage metering ledger, exact per call and including aborted runs; only covers data since it was enabled",
                            )
                          : t(
                              "Old: from activity stats (includes historical tasks); aborted runs are not counted and it cannot break down by model",
                            )
                      }
                      className={cn(
                        "min-h-11 rounded px-3 py-2 text-xs font-medium transition-colors md:min-h-0 md:px-2 md:py-0.5 md:text-[9px]",
                        tokenVersion === v
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <span className="text-xs font-normal text-muted-foreground">
                  {tokenVersion === "new" ? "llm_usage" : "activity"}
                </span>
              </div>
              {/* Profile tabs */}
              <div className="flex flex-wrap items-center gap-1">
                <button
                  type="button"
                  onClick={() => setTokenTab("all")}
                  className={cn(
                    "min-h-11 rounded-md px-2.5 py-2 text-xs font-medium transition-colors md:min-h-0 md:py-1 md:text-xs",
                    tokenTab === "all"
                      ? "bg-foreground text-background"
                      : "bg-muted/30 text-muted-foreground hover:text-foreground",
                  )}
                >
                  {t("All")}
                </button>
                {llmProfiles.map((p) => {
                  const key = Number(p.id);
                  const hasData = tokenByProfile.has(key) || (p.is_default && tokenByProfile.has(defaultProfileId));
                  const resolvedKey = tokenByProfile.has(key) ? key : p.is_default ? defaultProfileId : key;
                  return (
                    <button
                      type="button"
                      key={p.id}
                      onClick={() => setTokenTab(resolvedKey)}
                      className={cn(
                        "flex min-h-11 items-center gap-1 rounded-md px-2.5 py-2 text-xs font-medium transition-colors md:min-h-0 md:py-1 md:text-xs",
                        tokenTab === resolvedKey
                          ? "bg-foreground text-background"
                          : "bg-muted/30 text-muted-foreground hover:text-foreground",
                        !hasData && "opacity-40",
                      )}
                    >
                      {p.name}
                      {p.is_default && (
                        <span
                          className={cn(
                            "rounded px-1 py-0 text-[8px]",
                            tokenTab === resolvedKey
                              ? "bg-background/20 text-background"
                              : "bg-emerald-500/20 text-emerald-400",
                          )}
                        >
                          {t("Default")}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </CardHeader>

            {/* Body: metrics left + bar chart right */}
            <CardContent>
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-[220px_1fr]">
                {/* Left: key metrics */}
                <div className="flex flex-col gap-4">
                  {/* Total */}
                  <div>
                    <div className="text-xs text-muted-foreground">{t("Total (input+output)")}</div>
                    <div className="mt-0.5 text-3xl font-bold tabular-nums tracking-tight">
                      {formatTokens(displayedTokens.input + displayedTokens.output) || "—"}
                    </div>
                    <div className="mt-0.5 text-xs text-muted-foreground">
                      {t("{count} tasks", { count: displayedTokens.taskCount })}
                    </div>
                  </div>

                  {/* Per-type bars */}
                  <div className="space-y-3">
                    {(() => {
                      // input already includes cache; split into three non-overlapping segments: uncached input + cache hits + output = total.
                      const total = displayedTokens.input + displayedTokens.output;
                      return [
                        {
                          label: t("Input (uncached)"),
                          value: displayedTokens.input - displayedTokens.cacheRead,
                          barColor: dailyTrendConfig.input.color!,
                          text: "text-blue-400",
                        },
                        {
                          label: t("Cache hits"),
                          value: displayedTokens.cacheRead,
                          barColor: dailyTrendConfig.cacheRead.color!,
                          text: "text-emerald-400",
                        },
                        {
                          label: t("Output"),
                          value: displayedTokens.output,
                          barColor: dailyTrendConfig.output.color!,
                          text: "text-stone-400",
                        },
                      ].map(({ label, value, barColor, text }) => {
                        const pct = total > 0 ? (value / total) * 100 : 0;
                        return (
                          <div key={label}>
                            <div className="mb-1 flex items-center justify-between text-xs">
                              <span className="text-muted-foreground">{label}</span>
                              <span className={cn("font-mono font-semibold tabular-nums", text)}>
                                {formatTokens(value)}
                              </span>
                            </div>
                            <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                              <div
                                className="h-full rounded-full transition-all duration-500"
                                style={{ width: `${pct}%`, background: barColor }}
                              />
                            </div>
                          </div>
                        );
                      });
                    })()}
                  </div>

                  {/* Cache hit rate */}
                  {(() => {
                    // input already includes cache → hit rate = cache hits / total input.
                    const denominator = displayedTokens.input;
                    const hitPct = denominator > 0 ? Math.round((displayedTokens.cacheRead / denominator) * 100) : 0;
                    return (
                      <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2 text-xs">
                        <span className="text-muted-foreground">{t("Cache hit rate")}</span>
                        <span
                          className={cn(
                            "font-semibold tabular-nums",
                            hitPct > 50 ? "text-emerald-400" : "text-amber-400",
                          )}
                        >
                          {hitPct}%
                        </span>
                      </div>
                    );
                  })()}
                </div>

                {/* Right: daily bar chart */}
                <div className="flex min-h-0 flex-col">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap gap-3 text-[11px] text-muted-foreground">
                      {(["input", "output", "cacheRead"] as const).map((k) => (
                        <span key={k} className="flex items-center gap-1">
                          <span
                            className="inline-block size-2 rounded-sm"
                            style={{ background: dailyTrendConfig[k].color }}
                          />
                          {dailyTrendConfig[k].label}
                        </span>
                      ))}
                    </div>
                    <div className="flex max-w-full flex-wrap gap-0.5 rounded-md border bg-muted/30 p-0.5">
                      {(
                        [
                          { days: 7, label: t("7d") },
                          { days: 30, label: t("30d") },
                          { days: 90, label: t("3mo") },
                          { days: 180, label: t("6mo") },
                          { days: 365, label: t("1y") },
                        ] as const
                      ).map(({ days, label }) => (
                        <button
                          type="button"
                          key={days}
                          onClick={() => setTokenDays(days)}
                          className={cn(
                            "min-h-11 rounded px-3 text-xs font-medium transition-colors md:min-h-0 md:rounded md:px-2.5 md:py-0.5 md:text-[9px]",
                            tokenDays === days
                              ? "bg-background text-foreground shadow-sm"
                              : "text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  {dailyTokenData.length === 0 ? (
                    <div
                      className="flex flex-1 items-center justify-center rounded-lg border bg-muted/10 text-xs text-muted-foreground"
                      style={{ minHeight: 180 }}
                    >
                      {t("No data")}
                    </div>
                  ) : (
                    <ChartContainer config={dailyTrendConfig} className="h-[200px] w-full">
                      <BarChart data={dailyTokenData} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} maxBarSize={40}>
                        <CartesianGrid vertical={false} />
                        <XAxis
                          dataKey="date"
                          tickLine={false}
                          axisLine={false}
                          tick={{ fontSize: 10 }}
                          tickMargin={6}
                          interval="preserveStartEnd"
                        />
                        <YAxis
                          tickFormatter={(v) => formatTokens(Number(v))}
                          tickLine={false}
                          axisLine={false}
                          tick={{ fontSize: 10 }}
                          width={44}
                        />
                        <ChartTooltip
                          cursor={false}
                          content={
                            <ChartTooltipContent
                              indicator="line"
                              formatter={(value, name) => (
                                <div className="flex w-full items-center justify-between gap-4">
                                  <span>
                                    {(dailyTrendConfig as Record<string, { label: string }>)[String(name)]?.label ??
                                      String(name)}
                                  </span>
                                  <span className="font-mono font-semibold tabular-nums">
                                    {formatTokens(Number(value))}
                                  </span>
                                </div>
                              )}
                            />
                          }
                        />
                        <Bar dataKey="input" stackId="1" fill="var(--color-input)" radius={[0, 0, 0, 0]} />
                        <Bar dataKey="output" stackId="1" fill="var(--color-output)" radius={[0, 0, 0, 0]} />
                        <Bar dataKey="cacheRead" stackId="1" fill="var(--color-cacheRead)" radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ChartContainer>
                  )}
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </section>
  );

  const dashboardPanels = [
    {
      id: "operational-metrics" as const,
      content: (
        <section aria-label={t("Operational metrics")} className="grid gap-3 sm:grid-cols-3">
          <OperationsMetric
            icon={TargetIcon}
            label={t("Running tasks")}
            value={tasksReady ? (tasksByStatus.running ?? 0) : undefined}
            note={t("Tasks created over the last 7 days")}
            series={taskSeries}
          />
          <OperationsMetric
            icon={BugIcon}
            label={t("Open critical and high findings")}
            value={findingsReady ? openUrgentCount : undefined}
            note={t("New findings over the last 7 days")}
            series={findingSeries}
            attention={openUrgentCount > 0}
          />
          <Link href="/system/intercept/approvals" className="operations-metric-link rounded-lg">
            <OperationsMetric
              icon={ShieldCheckIcon}
              label={t("Approval queue")}
              value={approvalsReady ? pendingCount : undefined}
              note={pendingCount > 0 ? t("Waiting for review") : t("No pending interception approvals")}
              attention={pendingCount > 0}
            />
          </Link>
        </section>
      ),
    },
    {
      id: "tasks" as const,
      content: <OperationsTasks tasks={tasks} relative={fmtRel} />,
    },
    {
      id: "findings" as const,
      content: <OperationsFindings findings={findings} />,
    },
    {
      id: "timeline" as const,
      content: <OperationsTimeline items={recentActivity} relative={fmtRel} live={live} demo={MOCK} />,
    },
    {
      id: "diagnostics" as const,
      content: diagnosticsPanel,
    },
    {
      id: "model-usage" as const,
      content: modelUsagePanel,
    },
  ];

  const layoutChrome = (
    <div className="flex min-w-0 flex-col gap-3">
      <DashboardLayoutToolbar customizing={customizing} onCustomizingChange={setCustomizing} onReset={resetLayout} />
      <DashboardLayout
        tab={tab as DashboardTab}
        panels={dashboardPanels}
        customizing={customizing}
        placements={placements}
        onPlacementsChange={setPlacements}
      />
    </div>
  );

  return (
    <div className="operations-dashboard flex min-w-0 flex-1 flex-col gap-4">
      <WorkspaceTabs
        value={tab}
        onValueChange={setTab}
        tabs={[
          {
            value: "overview",
            label: t("Overview"),
            content: (
              <div className="flex min-w-0 flex-col gap-4">
                <header className="operations-hero">
                  <h1>{t("Operations overview")}</h1>
                  <p className="mt-2 text-muted-foreground text-sm">
                    {t("Track running tasks, urgent findings, and decisions awaiting review.")}
                  </p>
                </header>
                {layoutChrome}
              </div>
            ),
          },
          {
            value: "operations",
            label: t("Operations"),
            content: layoutChrome,
          },
          {
            value: "costs",
            label: t("LLM token usage"),
            content: layoutChrome,
          },
        ]}
      />
    </div>
  );
}
