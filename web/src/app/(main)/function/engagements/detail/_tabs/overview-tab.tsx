"use client";

import * as React from "react";

import Link from "next/link";

import { BriefcaseIcon, BugIcon, Building2Icon, TargetIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import type { Company, Engagement, Finding, Task } from "@/lib/types";

function StatCard({
  label,
  value,
  sub,
  icon: Icon,
}: {
  label: string;
  value: React.ReactNode;
  sub?: string;
  icon: React.ElementType;
}) {
  return (
    <Card className="gap-1.5">
      <CardHeader className="pb-0">
        <CardDescription className="flex items-center gap-1.5">
          <Icon className="size-3.5" /> {label}
        </CardDescription>
        <CardTitle className="text-2xl tabular-nums">{value}</CardTitle>
      </CardHeader>
      {sub ? <CardContent className="text-xs text-muted-foreground">{sub}</CardContent> : null}
    </Card>
  );
}

function dateRangeText(engagement: Engagement): string {
  if (!engagement.starts_on && !engagement.ends_on) return "—";
  return `${engagement.starts_on ?? "—"} – ${engagement.ends_on ?? "—"}`;
}

const ATTENTION = new Set(["pending", "in_progress", "confirmed"]);

export function OverviewTab({
  engagement,
  memberTasks,
  findings,
}: {
  engagement: Engagement;
  memberTasks: Task[];
  findings: Finding[];
  companies: Company[];
}) {
  const running = memberTasks.filter((task) => task.status === "running").length;
  const paused = memberTasks.filter((task) => task.status === "paused").length;
  const failed = memberTasks.filter((task) => task.status === "failed" || task.status === "timeout").length;
  const done = memberTasks.filter((task) => task.status === "done").length;
  const attention = findings.filter((f) => ATTENTION.has(f.status)).length;
  const bySev = {
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
  };
  const hostCount = (engagement.program_hosts ?? []).length;

  const recentTasks = React.useMemo(() => {
    return [...memberTasks]
      .sort((a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0))
      .slice(0, 8);
  }, [memberTasks]);

  const recentFindings = React.useMemo(() => {
    return [...findings]
      .sort((a, b) => Date.parse(b.ts || "") - Date.parse(a.ts || ""))
      .slice(0, 8);
  }, [findings]);

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label={t("Tasks")}
          value={memberTasks.length}
          icon={TargetIcon}
          sub={`${t("Running")} ${running} · ${t("Paused")} ${paused} · ${t("Failed")} ${failed} · ${t("Done")} ${done}`}
        />
        <StatCard
          label={t("Findings")}
          value={attention}
          icon={BugIcon}
          sub={`${t("Critical")} ${bySev.critical} · ${t("High")} ${bySev.high} · ${t("Medium")} ${bySev.medium} · ${t("Low")} ${bySev.low}`}
        />
        <StatCard label={t("Companies")} value={engagement.company_ids.length} icon={Building2Icon} />
        <StatCard
          label={t("Program")}
          value={engagement.bug_bounty ? hostCount : "—"}
          icon={BriefcaseIcon}
          sub={
            engagement.bug_bounty
              ? `${engagement.program_platform || "—"} · ${hostCount} ${t("In-scope hosts")}`
              : t("Not a bug bounty engagement")
          }
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base">{t("Tasks")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {recentTasks.length === 0 ? (
              <p className="text-muted-foreground text-sm">{t("No tasks in this engagement")}</p>
            ) : (
              recentTasks.map((task) => (
                <Link
                  key={task.id}
                  href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
                  className="flex items-center justify-between gap-3 rounded-md border px-3 py-2 hover:bg-accent/40"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium text-sm">{task.name?.trim() || task.description}</p>
                  </div>
                  <StatusBadge domain="task" value={task.status} dot />
                </Link>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base">{t("Findings")}</CardTitle>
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
                      <span className="truncate font-medium text-sm">
                        {finding.name?.trim() || finding.vulnclass}
                      </span>
                    </div>
                    <StatusBadge domain="finding" value={finding.status} dot />
                  </Link>
                );
              })
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardContent className="space-y-1 pt-4 text-sm text-muted-foreground">
          {engagement.description ? <p className="text-foreground">{engagement.description}</p> : null}
          <p>
            {t("Starts on")}: {dateRangeText(engagement)}
          </p>
          {engagement.hackerone_username ? (
            <p>
              {t("HackerOne username")}: @{engagement.hackerone_username}
            </p>
          ) : null}
          {engagement.bugcrowd_username ? (
            <p>
              {t("Bugcrowd username")}: @{engagement.bugcrowd_username}
            </p>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
