"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  BriefcaseIcon,
  BugIcon,
  CalendarIcon,
  FlagIcon,
  GaugeIcon,
  PencilIcon,
  PlusIcon,
  SearchIcon,
  TargetIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { EngagementFormSheet } from "@/app/(main)/function/engagements/_components/engagement-form";
import {
  computeEngagementStats,
  dateRangeText,
  type EngagementStats,
  relativeTime,
  SEVERITY_BAR_CLASS,
  SEVERITY_ORDER,
  TASK_STATUS_BAR_CLASS,
  TASK_STATUS_ORDER,
  type TaskStatusKey,
  timelineLabel,
} from "@/app/(main)/function/engagements/_components/engagement-stats";
import { StackedBar } from "@/app/(main)/function/engagements/_components/stacked-bar";
import { companyScopeSummary } from "@/app/(main)/function/tasks/page";
import { PageHeader } from "@/components/page-header";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type { Company, Engagement, Finding, Task } from "@/lib/types";
import { refreshOnUIEvents } from "@/lib/ui-events";
import { cn } from "@/lib/utils";

type StatusFilter = "all" | "active" | "archived";
type SortKey = "updated" | "name" | "tasks" | "findings";

const STATUS_FILTERS: StatusFilter[] = ["all", "active", "archived"];

function statusFilterLabel(value: StatusFilter): string {
  if (value === "active") return t("Active");
  if (value === "archived") return t("Archived");
  return t("All");
}

type EngagementRow = {
  engagement: Engagement;
  stats: EngagementStats;
  linkedCompanies: Company[];
};

function KpiCard({
  icon: Icon,
  label,
  value,
  children,
}: {
  icon: React.ElementType;
  label: string;
  value: React.ReactNode;
  children?: React.ReactNode;
}) {
  return (
    <Card className="gap-2 px-4 py-3">
      <div className="flex items-center justify-between gap-2">
        <p className="text-muted-foreground text-xs">{label}</p>
        <Icon className="size-3.5 text-muted-foreground" aria-hidden />
      </div>
      <p className="font-semibold text-2xl tabular-nums tracking-tight">{value}</p>
      {children}
    </Card>
  );
}

function taskStatusSegments(stats: EngagementStats) {
  const buckets: TaskStatusKey[] = [...TASK_STATUS_ORDER, "other"];
  return buckets.map((bucket) => ({
    key: bucket,
    value: stats.tasks.byStatus[bucket],
    className: TASK_STATUS_BAR_CLASS[bucket],
  }));
}

function severitySegments(severity: EngagementStats["findings"]["bySeverity"]) {
  return SEVERITY_ORDER.map((key) => ({
    key,
    value: severity[key],
    className: SEVERITY_BAR_CLASS[key],
  }));
}

function TimelineRow({ engagement, stats }: { engagement: Engagement; stats: EngagementStats }) {
  const label = timelineLabel(stats.timeline);
  const unscheduled = stats.timeline.phase === "unscheduled";
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="inline-flex items-center gap-1.5 text-muted-foreground">
          <CalendarIcon className="size-3.5" aria-hidden />
          {dateRangeText(engagement)}
        </span>
        <span
          className={cn("font-medium", unscheduled || stats.timeline.phase === "ended" ? "text-muted-foreground" : "")}
        >
          {label}
        </span>
      </div>
      {stats.timeline.progressPct != null ? (
        <Progress value={stats.timeline.progressPct} aria-label={t("Engagement timeline")} />
      ) : null}
    </div>
  );
}

function EngagementCard({
  row,
  onEdit,
  onDelete,
}: {
  row: EngagementRow;
  onEdit: (engagement: Engagement) => void;
  onDelete: (engagement: Engagement) => void;
}) {
  const { engagement, stats, linkedCompanies } = row;
  const visibleCompanies = linkedCompanies.slice(0, 4);
  const moreCompanies = linkedCompanies.length - visibleCompanies.length;
  const usernames = [
    engagement.hackerone_username
      ? { label: t("HackerOne username"), value: `@${engagement.hackerone_username}` }
      : null,
    engagement.bugcrowd_username ? { label: t("Bugcrowd username"), value: `@${engagement.bugcrowd_username}` } : null,
  ].filter((item): item is { label: string; value: string } => item != null);

  return (
    <Card className="gap-0 py-0">
      <CardContent className="flex flex-col gap-4 p-4">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Link
                href={`/function/engagements/detail?id=${engagement.id}`}
                className="truncate font-semibold text-base hover:underline"
              >
                {engagement.name}
              </Link>
              <Badge variant={engagement.status === "active" ? "default" : "secondary"}>
                {engagement.status === "active" ? t("Active") : t("Archived")}
              </Badge>
              {engagement.bug_bounty ? (
                <Badge variant="outline" className="gap-1">
                  <FlagIcon className="size-3" aria-hidden />
                  {engagement.program_platform || t("Program")}
                  {stats.hostCount > 0 ? ` · ${stats.hostCount} ${t("In-scope hosts")}` : ""}
                </Badge>
              ) : null}
            </div>
            {engagement.description ? (
              <p className="line-clamp-2 text-muted-foreground text-sm">{engagement.description}</p>
            ) : null}
            {usernames.length > 0 ? (
              <p className="flex flex-wrap items-center gap-x-2 text-muted-foreground text-xs">
                {usernames.map((username) => (
                  <span key={username.label} title={username.label}>
                    {username.value}
                  </span>
                ))}
              </p>
            ) : null}
          </div>
          <div className="flex shrink-0 items-center gap-1">
            <Button
              variant="ghost"
              size="icon"
              className="size-7"
              aria-label={t("Edit engagement")}
              onClick={() => onEdit(engagement)}
            >
              <PencilIcon className="size-3.5" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="size-7 text-muted-foreground hover:text-destructive"
              aria-label={t("Delete")}
              onClick={() => onDelete(engagement)}
            >
              <Trash2Icon className="size-3.5" />
            </Button>
          </div>
        </div>

        <TimelineRow engagement={engagement} stats={stats} />

        <div className="flex flex-wrap items-center gap-1.5">
          {visibleCompanies.length === 0 ? (
            <span className="text-muted-foreground text-xs">{t("No companies linked")}</span>
          ) : (
            <>
              {visibleCompanies.map((company) => (
                <Badge
                  key={company.id}
                  variant="secondary"
                  className="max-w-[12rem] truncate"
                  title={companyScopeSummary(company)}
                >
                  {company.name}
                </Badge>
              ))}
              {moreCompanies > 0 ? (
                <Badge variant="outline" className="tabular-nums">
                  +{moreCompanies}
                </Badge>
              ) : null}
              {stats.assetCount > 0 ? (
                <span className="ml-1 text-muted-foreground text-xs">
                  {t("{count} assets", { count: stats.assetCount })}
                </span>
              ) : null}
            </>
          )}
        </div>

        <div className="grid grid-cols-2 gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-4">
          <div className="min-w-0 space-y-1">
            <p className="text-muted-foreground text-xs">{t("Tasks")}</p>
            <p className="font-semibold text-lg tabular-nums leading-none">{stats.taskCount}</p>
            <StackedBar label={t("Tasks by status")} segments={taskStatusSegments(stats)} />
            <p className="truncate text-[11px] text-muted-foreground">
              {t("Running")} {stats.tasks.byStatus.running} · {t("Done")} {stats.tasks.byStatus.done}
            </p>
          </div>
          <div className="min-w-0 space-y-1">
            <p className="text-muted-foreground text-xs">{t("Findings")}</p>
            <p className="font-semibold text-lg tabular-nums leading-none">{stats.findings.total}</p>
            <StackedBar label={t("Findings by severity")} segments={severitySegments(stats.findings.bySeverity)} />
            <p className="truncate text-[11px] text-muted-foreground">
              {stats.findings.open} {t("Open")} · {stats.findings.bySeverity.critical} {t("Critical")}
            </p>
          </div>
          <div className="min-w-0 space-y-1">
            <p className="text-muted-foreground text-xs">{t("Goal progress")}</p>
            <p className="font-semibold text-lg tabular-nums leading-none">
              {stats.tasks.goalPct != null ? `${stats.tasks.goalPct}%` : "—"}
            </p>
            <Progress value={stats.tasks.goalPct ?? 0} aria-label={t("Goal progress")} />
            <p className="truncate text-[11px] text-muted-foreground">
              {stats.tasks.goalsTotal > 0
                ? t("Goals {met}/{total}", { met: stats.tasks.goalsMet, total: stats.tasks.goalsTotal })
                : "—"}
            </p>
          </div>
          <div className="min-w-0 space-y-1">
            <p className="text-muted-foreground text-xs">{t("Last activity")}</p>
            <p className="font-semibold text-lg tabular-nums leading-none">{relativeTime(stats.lastActivityUnix)}</p>
            <p className="truncate pt-0.5 text-[11px] text-muted-foreground tabular-nums">
              {stats.lastActivityUnix
                ? formatShortDateTime(stats.lastActivityUnix * 1000, { seconds: false, year: true })
                : "—"}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
          <Link
            href={`/function/engagements/detail?id=${engagement.id}&tab=tasks`}
            className="inline-flex items-center gap-1 text-muted-foreground hover:text-foreground"
          >
            {t("Tasks")}
            {stats.taskCount > 0 ? <span className="tabular-nums">({stats.taskCount})</span> : null}
            <ArrowUpRightIcon className="size-3" aria-hidden />
          </Link>
          <Link
            href={`/function/engagements/detail?id=${engagement.id}&tab=findings`}
            className="inline-flex items-center gap-1 text-muted-foreground hover:text-foreground"
          >
            {t("Findings")}
            {stats.findings.total > 0 ? <span className="tabular-nums">({stats.findings.total})</span> : null}
            <ArrowUpRightIcon className="size-3" aria-hidden />
          </Link>
          {engagement.bug_bounty ? (
            <Link
              href={`/function/engagements/detail?id=${engagement.id}&tab=program`}
              className="inline-flex items-center gap-1 text-muted-foreground hover:text-foreground"
            >
              {t("Program")}
              <ArrowUpRightIcon className="size-3" aria-hidden />
            </Link>
          ) : null}
        </div>
      </CardContent>
    </Card>
  );
}

function LoadingCards() {
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {[0, 1].map((index) => (
        <Card key={index} className="gap-3 p-4">
          <Skeleton className="h-5 w-40" />
          <Skeleton className="h-4 w-full" />
          <Skeleton className="h-2 w-full" />
          <div className="grid grid-cols-4 gap-3">
            {[0, 1, 2, 3].map((cell) => (
              <Skeleton key={cell} className="h-16 w-full" />
            ))}
          </div>
        </Card>
      ))}
    </div>
  );
}

export default function EngagementsPage() {
  const [engagements, setEngagements] = React.useState<Engagement[]>([]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<StatusFilter>("all");
  const [sortKey, setSortKey] = React.useState<SortKey>("updated");
  const [formOpen, setFormOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<Engagement | null>(null);
  const [deleting, setDeleting] = React.useState<Engagement | null>(null);

  const companiesByID = React.useMemo(() => new Map(companies.map((c) => [c.id, c])), [companies]);

  const refresh = React.useCallback(() => {
    return Promise.all([api.engagements(), api.companies(), api.tasks()])
      .then(([nextEngagements, nextCompanies, taskResult]) => {
        setEngagements(nextEngagements);
        setCompanies(nextCompanies);
        setTasks(taskResult.tasks);
      })
      .catch((error) => {
        toast.error(t("Failed to load engagements"));
        console.error(error);
      })
      .finally(() => setLoaded(true));
  }, []);

  const refreshFindings = React.useCallback(() => {
    api
      .findings()
      .then(setFindings)
      .catch(() => {
        // Keep the previous finding snapshot so engagement stats stay visible.
      });
  }, []);

  React.useEffect(() => {
    void refresh();
    refreshFindings();
  }, [refresh, refreshFindings]);

  React.useEffect(() => {
    return refreshOnUIEvents(
      ["engagements", "assets", "tasks", "findings"],
      () => {
        void refresh();
        refreshFindings();
      },
      5000,
    );
  }, [refresh, refreshFindings]);

  const rows = React.useMemo<EngagementRow[]>(() => {
    const now = Date.now();
    return engagements.map((engagement) => {
      const linkedCompanies = engagement.company_ids
        .map((id) => companiesByID.get(id))
        .filter((company): company is Company => company != null);
      return {
        engagement,
        stats: computeEngagementStats(engagement, tasks, findings, companies, now),
        linkedCompanies,
      };
    });
  }, [engagements, companiesByID, tasks, findings, companies]);

  const portfolio = React.useMemo(() => {
    const totalTasks = rows.reduce((sum, row) => sum + row.stats.taskCount, 0);
    const tasksByStatus: Record<TaskStatusKey, number> = {
      running: 0,
      queued: 0,
      paused: 0,
      done: 0,
      failed: 0,
      other: 0,
    };
    const severity = { critical: 0, high: 0, medium: 0, low: 0 };
    let findingsTotal = 0;
    let findingsOpen = 0;
    let goalsMet = 0;
    let goalsTotal = 0;
    for (const { stats } of rows) {
      for (const key of Object.keys(tasksByStatus) as TaskStatusKey[]) {
        tasksByStatus[key] += stats.tasks.byStatus[key];
      }
      for (const key of SEVERITY_ORDER) severity[key] += stats.findings.bySeverity[key];
      findingsTotal += stats.findings.total;
      findingsOpen += stats.findings.open;
      goalsMet += stats.tasks.goalsMet;
      goalsTotal += stats.tasks.goalsTotal;
    }
    return {
      activeCount: rows.filter((row) => row.engagement.status === "active").length,
      archivedCount: rows.filter((row) => row.engagement.status === "archived").length,
      totalTasks,
      tasksByStatus,
      findingsTotal,
      findingsOpen,
      severity,
      goalsMet,
      goalsTotal,
      goalPct: goalsTotal > 0 ? Math.round((goalsMet / goalsTotal) * 100) : null,
    };
  }, [rows]);

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    const matches = rows.filter(({ engagement, linkedCompanies }) => {
      if (statusFilter !== "all" && engagement.status !== statusFilter) return false;
      if (!q) return true;
      const haystack = [
        engagement.name,
        engagement.description,
        engagement.hackerone_username,
        engagement.bugcrowd_username,
        engagement.program_platform,
        ...linkedCompanies.map((company) => company.name),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });

    const comparators: Record<SortKey, (left: EngagementRow, right: EngagementRow) => number> = {
      updated: (left, right) => {
        const archivedRank =
          Number(left.engagement.status === "archived") - Number(right.engagement.status === "archived");
        if (archivedRank !== 0) return archivedRank;
        return right.engagement.updated_at.localeCompare(left.engagement.updated_at);
      },
      name: (left, right) => left.engagement.name.localeCompare(right.engagement.name),
      tasks: (left, right) =>
        right.stats.taskCount - left.stats.taskCount || right.stats.findings.total - left.stats.findings.total,
      findings: (left, right) =>
        right.stats.findings.total - left.stats.findings.total || right.stats.taskCount - left.stats.taskCount,
    };
    return matches.sort(comparators[sortKey]);
  }, [rows, search, statusFilter, sortKey]);

  const filtersActive = search.trim().length > 0 || statusFilter !== "all" || sortKey !== "updated";

  async function confirmDelete() {
    if (!deleting) return;
    try {
      await api.deleteEngagement(deleting.id);
      toast.success(t("Delete"));
      setDeleting(null);
      void refresh();
      refreshFindings();
    } catch (error) {
      toast.error(t("Delete failed: {error}", { error: (error as Error).message }));
    }
  }

  let listContent: React.ReactNode;
  if (!loaded) {
    listContent = <LoadingCards />;
  } else if (filtered.length === 0) {
    listContent = (
      <Empty className="border bg-card py-12">
        <EmptyHeader>
          <EmptyTitle>
            {engagements.length === 0 ? t("No engagements yet.") : t("No engagements match your filters.")}
          </EmptyTitle>
          {engagements.length === 0 ? (
            <EmptyDescription>{t("Create an engagement to group companies, tasks, and findings.")}</EmptyDescription>
          ) : null}
        </EmptyHeader>
        {engagements.length === 0 ? (
          <Button
            size="sm"
            onClick={() => {
              setEditing(null);
              setFormOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            {t("New engagement")}
          </Button>
        ) : (
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              setSearch("");
              setStatusFilter("all");
              setSortKey("updated");
            }}
          >
            {t("Clear filters")}
          </Button>
        )}
      </Empty>
    );
  } else {
    listContent = (
      <div className="grid gap-4 lg:grid-cols-2">
        {filtered.map((row) => (
          <EngagementCard
            key={row.engagement.id}
            row={row}
            onEdit={(engagement) => {
              setEditing(engagement);
              setFormOpen(true);
            }}
            onDelete={setDeleting}
          />
        ))}
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <PageHeader
        title={t("Engagements")}
        description={t("Companies, tasks, findings and program scope grouped by engagement.")}
        actions={
          <Button
            size="sm"
            onClick={() => {
              setEditing(null);
              setFormOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            {t("New engagement")}
          </Button>
        }
      />

      <div className="mb-3 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard icon={BriefcaseIcon} label={t("Active engagements")} value={portfolio.activeCount}>
          <p className="text-muted-foreground text-xs">
            {t("{count} total", { count: engagements.length })} · {t("Archived")} {portfolio.archivedCount}
          </p>
        </KpiCard>
        <KpiCard icon={TargetIcon} label={t("Total tasks")} value={portfolio.totalTasks}>
          <StackedBar
            label={t("Tasks by status")}
            segments={[...TASK_STATUS_ORDER, "other" as const].map((bucket) => ({
              key: bucket,
              value: portfolio.tasksByStatus[bucket],
              className: TASK_STATUS_BAR_CLASS[bucket],
            }))}
          />
          <p className="text-muted-foreground text-xs">
            {t("Running")} {portfolio.tasksByStatus.running} · {t("Queued")} {portfolio.tasksByStatus.queued} ·{" "}
            {t("Done")} {portfolio.tasksByStatus.done}
          </p>
        </KpiCard>
        <KpiCard icon={BugIcon} label={t("Findings")} value={portfolio.findingsTotal}>
          <StackedBar label={t("Findings by severity")} segments={severitySegments(portfolio.severity)} />
          <p className="text-muted-foreground text-xs">
            {portfolio.findingsOpen} {t("Open")} · {portfolio.severity.critical} {t("Critical")} ·{" "}
            {portfolio.severity.high} {t("High")}
          </p>
        </KpiCard>
        <KpiCard
          icon={GaugeIcon}
          label={t("Goal progress")}
          value={portfolio.goalPct != null ? `${portfolio.goalPct}%` : "—"}
        >
          <Progress value={portfolio.goalPct ?? 0} aria-label={t("Goal progress")} />
          <p className="text-muted-foreground text-xs">
            {portfolio.goalsTotal > 0
              ? t("Goals {met}/{total}", { met: portfolio.goalsMet, total: portfolio.goalsTotal })
              : "—"}
          </p>
        </KpiCard>
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative w-full max-w-sm sm:flex-1">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="h-9 pl-8"
            placeholder={t("Search engagements")}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        <ToggleGroup
          type="single"
          value={statusFilter}
          onValueChange={(value) => {
            if (value) setStatusFilter(value as StatusFilter);
          }}
          variant="outline"
          size="sm"
          spacing={0}
          aria-label={t("Status")}
        >
          {STATUS_FILTERS.map((value) => (
            <ToggleGroupItem key={value} value={value} aria-label={statusFilterLabel(value)}>
              {statusFilterLabel(value)}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>

        <Select value={sortKey} onValueChange={(value) => setSortKey(value as SortKey)}>
          <SelectTrigger size="sm" className="w-44" aria-label={t("Sort by")}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="updated">{t("Recently updated")}</SelectItem>
            <SelectItem value="name">{t("Name")}</SelectItem>
            <SelectItem value="tasks">{t("Most tasks")}</SelectItem>
            <SelectItem value="findings">{t("Most findings")}</SelectItem>
          </SelectContent>
        </Select>

        <div className="ml-auto flex items-center gap-2 text-muted-foreground text-xs">
          <span className="tabular-nums">
            {t("{shown} of {total}", { shown: filtered.length, total: rows.length })}
          </span>
          {filtersActive ? (
            <Button
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs"
              onClick={() => {
                setSearch("");
                setStatusFilter("all");
                setSortKey("updated");
              }}
            >
              {t("Clear filters")}
            </Button>
          ) : null}
        </div>
      </div>

      {listContent}

      <EngagementFormSheet
        open={formOpen}
        onOpenChange={setFormOpen}
        engagement={editing}
        companies={companies}
        onSaved={() => refresh()}
      />

      <AlertDialog open={deleting != null} onOpenChange={(open) => !open && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Delete engagement?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("Tasks in this engagement will become unassigned. Companies are not affected.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => void confirmDelete()}>{t("Delete")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
