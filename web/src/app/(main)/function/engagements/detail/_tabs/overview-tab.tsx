"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  BriefcaseIcon,
  BugIcon,
  Building2Icon,
  CalendarIcon,
  FlagIcon,
  GaugeIcon,
  TargetIcon,
} from "lucide-react";

import {
  computeEngagementStats,
  dateRangeText,
  relativeTime,
  SEVERITY_BAR_CLASS,
  SEVERITY_ORDER,
  TASK_STATUS_BAR_CLASS,
  TASK_STATUS_ORDER,
  type TaskStatusKey,
  taskStatusLabel,
  timelineLabel,
} from "@/app/(main)/function/engagements/_components/engagement-stats";
import { StackedBar } from "@/app/(main)/function/engagements/_components/stacked-bar";
import { companyScopeSummary } from "@/app/(main)/function/tasks/page";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { t } from "@/i18n";
import { formatShortDateTime, formatTokens } from "@/lib/format";
import { statusMeta } from "@/lib/status";
import type { Company, Engagement, Finding, Task } from "@/lib/types";

const FINDING_STATUS_ORDER = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
] as const;

const TASK_BUCKETS: TaskStatusKey[] = [...TASK_STATUS_ORDER, "other"];

function StatCard({
  label,
  value,
  icon: Icon,
  children,
}: {
  label: string;
  value: React.ReactNode;
  icon: React.ElementType;
  children?: React.ReactNode;
}) {
  return (
    <Card className="gap-1.5">
      <CardHeader className="pb-0">
        <div className="flex items-center gap-1.5 text-muted-foreground text-xs">
          <Icon className="size-3.5" aria-hidden />
          {label}
        </div>
        <CardTitle className="text-2xl tabular-nums">{value}</CardTitle>
      </CardHeader>
      {children ? <CardContent className="space-y-2 text-muted-foreground text-xs">{children}</CardContent> : null}
    </Card>
  );
}

function CardLink({ href, label }: { href: string; label: string }) {
  return (
    <Link href={href} className="inline-flex items-center gap-1 text-muted-foreground text-xs hover:text-foreground">
      {label}
      <ArrowUpRightIcon className="size-3" aria-hidden />
    </Link>
  );
}

export function OverviewTab({
  engagement,
  memberTasks,
  findings,
  companies,
}: {
  engagement: Engagement;
  memberTasks: Task[];
  findings: Finding[];
  companies: Company[];
}) {
  const stats = React.useMemo(
    () => computeEngagementStats(engagement, memberTasks, findings, companies),
    [engagement, memberTasks, findings, companies],
  );
  const companiesByID = React.useMemo(() => new Map(companies.map((company) => [company.id, company])), [companies]);
  const linkedCompanies = engagement.company_ids
    .map((companyID) => companiesByID.get(companyID))
    .filter((company): company is Company => company != null);

  const recentTasks = React.useMemo(() => {
    return [...memberTasks]
      .sort((a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0))
      .slice(0, 8);
  }, [memberTasks]);

  const recentFindings = React.useMemo(() => {
    return [...findings].sort((a, b) => Date.parse(b.ts || "") - Date.parse(a.ts || "")).slice(0, 8);
  }, [findings]);

  const taskSegments = TASK_BUCKETS.map((bucket) => ({
    key: bucket,
    value: stats.tasks.byStatus[bucket],
    className: TASK_STATUS_BAR_CLASS[bucket],
  }));
  const severitySegments = SEVERITY_ORDER.map((key) => ({
    key,
    value: stats.findings.bySeverity[key],
    className: SEVERITY_BAR_CLASS[key],
  }));
  const openStatusCounts = FINDING_STATUS_ORDER.map((status) => ({
    status,
    count: stats.findings.byStatus[status] ?? 0,
  })).filter((item) => item.count > 0);

  const baseHref = `/function/engagements/detail?id=${engagement.id}`;

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label={t("Tasks")} value={stats.taskCount} icon={TargetIcon}>
          <p>
            {t("Running")} {stats.tasks.byStatus.running} · {t("Paused")} {stats.tasks.byStatus.paused} · {t("Failed")}{" "}
            {stats.tasks.byStatus.failed} · {t("Done")} {stats.tasks.byStatus.done}
          </p>
          <div className="space-y-1">
            <Progress value={stats.tasks.goalPct ?? 0} aria-label={t("Goal progress")} />
            <p>
              {stats.tasks.goalsTotal > 0
                ? t("Goals {met}/{total}", { met: stats.tasks.goalsMet, total: stats.tasks.goalsTotal })
                : t("Goal progress")}
            </p>
          </div>
        </StatCard>

        <StatCard label={t("Findings")} value={stats.findings.total} icon={BugIcon}>
          <StackedBar label={t("Findings by severity")} segments={severitySegments} />
          <p>
            {stats.findings.open} {t("Open findings")} · {stats.findings.bySeverity.critical} {t("Critical")} ·{" "}
            {stats.findings.bySeverity.high} {t("High")}
          </p>
        </StatCard>

        <StatCard label={t("Companies")} value={stats.companyCount} icon={Building2Icon}>
          <p>{t("{count} assets", { count: stats.assetCount })}</p>
          <p>
            {linkedCompanies
              .slice(0, 2)
              .map((company) => company.name)
              .join(" · ") || t("No companies linked")}
          </p>
        </StatCard>

        <StatCard label={t("Program")} value={engagement.bug_bounty ? stats.hostCount : "—"} icon={BriefcaseIcon}>
          {engagement.bug_bounty ? (
            <>
              <p>
                {engagement.program_platform || "—"} · {stats.hostCount} {t("In-scope hosts")}
              </p>
              {engagement.program_fetch_error ? (
                <p className="line-clamp-2 text-destructive">{engagement.program_fetch_error}</p>
              ) : null}
            </>
          ) : (
            <p>{t("Not a bug bounty engagement")}</p>
          )}
        </StatCard>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="gap-3">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardTitle className="flex items-center gap-1.5 text-base">
              <GaugeIcon className="size-4 text-muted-foreground" aria-hidden />
              {t("Tasks by status")}
            </CardTitle>
            <CardLink href={`${baseHref}&tab=tasks`} label={t("Tasks")} />
          </CardHeader>
          <CardContent className="space-y-3">
            <StackedBar label={t("Tasks by status")} segments={taskSegments} className="h-2" />
            <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
              {TASK_BUCKETS.filter((bucket) => bucket !== "other" || stats.tasks.byStatus.other > 0).map((bucket) => (
                <div key={bucket} className="flex items-center justify-between gap-2">
                  <dt className="flex items-center gap-1.5 text-muted-foreground">
                    <span className={`inline-block size-2 rounded-full ${TASK_STATUS_BAR_CLASS[bucket]}`} aria-hidden />
                    {taskStatusLabel(bucket)}
                  </dt>
                  <dd className="font-semibold tabular-nums">{stats.tasks.byStatus[bucket]}</dd>
                </div>
              ))}
            </dl>
            <div className="space-y-1 border-t pt-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{t("Total (input+output)")}</span>
                <span className="font-semibold tabular-nums">{formatTokens(stats.tasks.tokens.total)}</span>
              </div>
              <p className="text-muted-foreground">
                {t("Input tokens")} {formatTokens(stats.tasks.tokens.input)} · {t("Output tokens")}{" "}
                {formatTokens(stats.tasks.tokens.output)} · {t("Cache read")}{" "}
                {formatTokens(stats.tasks.tokens.cacheRead)}
              </p>
            </div>
          </CardContent>
        </Card>

        <Card className="gap-3">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-0">
            <CardTitle className="flex items-center gap-1.5 text-base">
              <BugIcon className="size-4 text-muted-foreground" aria-hidden />
              {t("Findings by severity")}
            </CardTitle>
            <CardLink href={`${baseHref}&tab=findings`} label={t("Findings")} />
          </CardHeader>
          <CardContent className="space-y-3">
            <StackedBar label={t("Findings by severity")} segments={severitySegments} className="h-2" />
            <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
              {SEVERITY_ORDER.map((key) => (
                <div key={key} className="flex items-center justify-between gap-2">
                  <dt>
                    <StatusBadge domain="severity" value={key} dot />
                  </dt>
                  <dd className="font-semibold tabular-nums">{stats.findings.bySeverity[key]}</dd>
                </div>
              ))}
            </dl>
            {openStatusCounts.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5 border-t pt-3 text-xs">
                {openStatusCounts.map(({ status, count }) => (
                  <span key={status} className="inline-flex items-center gap-1">
                    <StatusBadge domain="finding" value={status} dot />
                    <span className="font-semibold tabular-nums">{count}</span>
                  </span>
                ))}
              </div>
            ) : (
              <p className="border-t pt-3 text-muted-foreground text-xs">{t("No findings yet")}</p>
            )}
            <p className="text-muted-foreground text-xs">
              {stats.findings.open} {t("Open findings")} · {stats.findings.verified} {t("Verified")}
            </p>
          </CardContent>
        </Card>

        <Card className="gap-3">
          <CardHeader className="pb-0">
            <CardTitle className="flex items-center gap-1.5 text-base">
              <CalendarIcon className="size-4 text-muted-foreground" aria-hidden />
              {t("Engagement timeline")}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <dl className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-muted-foreground">{t("Starts on")}</dt>
                <dd className="font-medium tabular-nums">{engagement.starts_on ?? "—"}</dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-muted-foreground">{t("Ends on")}</dt>
                <dd className="font-medium tabular-nums">{engagement.ends_on ?? "—"}</dd>
              </div>
            </dl>
            <div className="space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{timelineLabel(stats.timeline)}</span>
                <span className="font-semibold tabular-nums">
                  {stats.timeline.progressPct != null ? `${stats.timeline.progressPct}%` : "—"}
                </span>
              </div>
              <Progress value={stats.timeline.progressPct ?? 0} aria-label={t("Engagement timeline")} />
              <p className="text-muted-foreground">{dateRangeText(engagement)}</p>
            </div>
            <dl className="space-y-1.5 border-t pt-3">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-muted-foreground">{t("Last activity")}</dt>
                <dd className="font-medium">
                  {stats.lastActivityUnix ? relativeTime(stats.lastActivityUnix) : "—"}
                  {stats.lastActivityUnix ? (
                    <span className="ml-1.5 text-muted-foreground tabular-nums">
                      {formatShortDateTime(stats.lastActivityUnix * 1000, { seconds: false, year: true })}
                    </span>
                  ) : null}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-muted-foreground">{t("Created at")}</dt>
                <dd className="font-medium tabular-nums">
                  {formatShortDateTime(engagement.created_at, { seconds: false, year: true, empty: "—" })}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-muted-foreground">{t("Updated")}</dt>
                <dd className="font-medium tabular-nums">
                  {formatShortDateTime(engagement.updated_at, { seconds: false, year: true, empty: "—" })}
                </dd>
              </div>
            </dl>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
            <CardTitle className="text-base">{t("Tasks")}</CardTitle>
            <CardLink href={`${baseHref}&tab=tasks`} label={t("Tasks")} />
          </CardHeader>
          <CardContent className="space-y-2">
            {recentTasks.length === 0 ? (
              <p className="text-muted-foreground text-sm">{t("No tasks in this engagement")}</p>
            ) : (
              recentTasks.map((task) => {
                const goalPct =
                  task.goals_total && task.goals_total > 0
                    ? Math.round(((task.goals_met ?? 0) / task.goals_total) * 100)
                    : null;
                return (
                  <Link
                    key={task.id}
                    href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
                    className="flex items-center justify-between gap-3 rounded-md border px-3 py-2 hover:bg-accent/40"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <p className="truncate font-medium text-sm">{task.name?.trim() || task.description}</p>
                      <p className="truncate text-muted-foreground text-xs">
                        {[
                          task.category_name,
                          task.engine_mode ? statusMeta("engine", task.engine_mode).label : null,
                          goalPct != null
                            ? `${t("Goal progress")} ${goalPct}% (${task.goals_met ?? 0}/${task.goals_total})`
                            : null,
                          relativeTime(task.last_activity_unix ?? task.created_unix),
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                      </p>
                    </div>
                    <StatusBadge domain="task" value={task.status} dot />
                  </Link>
                );
              })
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
            <CardTitle className="text-base">{t("Findings")}</CardTitle>
            <CardLink href={`${baseHref}&tab=findings`} label={t("Findings")} />
          </CardHeader>
          <CardContent className="space-y-2">
            {recentFindings.length === 0 ? (
              <p className="text-muted-foreground text-sm">{t("No findings yet")}</p>
            ) : (
              recentFindings.map((finding) => {
                const id = finding.finding_id || finding.id;
                return (
                  <Link
                    key={id}
                    href={`/function/findings/detail?id=${encodeURIComponent(id)}`}
                    className="flex items-center justify-between gap-3 rounded-md border px-3 py-2 hover:bg-accent/40"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <StatusBadge domain="severity" value={finding.severity} dot />
                      <div className="min-w-0">
                        <p className="truncate font-medium text-sm">{finding.name?.trim() || finding.vulnclass}</p>
                        <p className="truncate text-muted-foreground text-xs">
                          {[
                            finding.vulnclass,
                            finding.ts ? formatShortDateTime(finding.ts, { seconds: false, year: true }) : null,
                          ]
                            .filter(Boolean)
                            .join(" · ")}
                        </p>
                      </div>
                    </div>
                    <StatusBadge domain="finding" value={finding.status} dot />
                  </Link>
                );
              })
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
            <CardTitle className="text-base">{t("Companies & scope")}</CardTitle>
            <CardLink href={`${baseHref}&tab=companies`} label={t("Companies")} />
          </CardHeader>
          <CardContent className="space-y-2">
            {linkedCompanies.length === 0 ? (
              <p className="text-muted-foreground text-sm">{t("No companies linked")}</p>
            ) : (
              linkedCompanies.map((company) => (
                <div
                  key={company.id}
                  className="flex flex-wrap items-start justify-between gap-2 rounded-md border px-3 py-2"
                >
                  <div className="min-w-0 space-y-0.5">
                    <p className="font-medium text-sm">{company.name}</p>
                    <p className="break-words text-muted-foreground text-xs">{companyScopeSummary(company)}</p>
                  </div>
                  <Badge variant="secondary" className="tabular-nums">
                    {t("{count} assets", { count: company.asset_count ?? 0 })}
                  </Badge>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base">{t("Details")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            {engagement.description ? <p>{engagement.description}</p> : null}
            <dl className="grid gap-1.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-muted-foreground">{t("Starts on")}</dt>
                <dd className="tabular-nums">{dateRangeText(engagement)}</dd>
              </div>
              {engagement.hackerone_username ? (
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-muted-foreground">{t("HackerOne username")}</dt>
                  <dd>@{engagement.hackerone_username}</dd>
                </div>
              ) : null}
              {engagement.bugcrowd_username ? (
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-muted-foreground">{t("Bugcrowd username")}</dt>
                  <dd>@{engagement.bugcrowd_username}</dd>
                </div>
              ) : null}
              {engagement.bug_bounty && engagement.program_url ? (
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-muted-foreground">{t("Program URL")}</dt>
                  <dd className="min-w-0 truncate">
                    <a
                      href={engagement.program_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 hover:underline"
                    >
                      <FlagIcon className="size-3" aria-hidden />
                      {engagement.program_url}
                    </a>
                  </dd>
                </div>
              ) : null}
              {engagement.program_fetched_at ? (
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-muted-foreground">{t("Program fetched at")}</dt>
                  <dd className="tabular-nums">
                    {formatShortDateTime(engagement.program_fetched_at, { seconds: false, year: true, empty: "—" })}
                  </dd>
                </div>
              ) : null}
            </dl>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
