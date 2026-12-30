"use client";

import Link from "next/link";

import { motion, useReducedMotion } from "framer-motion";
import {
  ActivityIcon,
  ArrowUpRightIcon,
  ChevronDownIcon,
  CircleAlertIcon,
  ClockIcon,
  type LucideIcon,
} from "lucide-react";
import { Area, AreaChart } from "recharts";

import { StatusBadge } from "@/components/status-badge";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader } from "@/components/ui/card";
import { ChartContainer } from "@/components/ui/chart";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Progress } from "@/components/ui/progress";
import { t } from "@/i18n";
import type { Activity, Finding, Task } from "@/lib/types";
import { cn } from "@/lib/utils";

const severityOrder = ["critical", "high", "medium", "low"] as const;
const taskOrder: Record<string, number> = { running: 0, queued: 1, paused: 2, failed: 3 };
const day = 86_400_000;

export function sevenDaySeries(timestamps: number[], now = Date.now()) {
  const cutoff = Math.floor(now / day) - 6;
  const counts = Array.from({ length: 7 }, () => ({ count: 0 }));
  for (const timestamp of timestamps) {
    const index = Math.floor(timestamp / day) - cutoff;
    if (Number.isFinite(index) && index >= 0 && index < counts.length) counts[index].count++;
  }
  return counts;
}

export function OperationsMetric({
  icon: Icon,
  label,
  value,
  note,
  series,
  attention = false,
}: {
  icon: LucideIcon;
  label: string;
  value?: number;
  note: string;
  series?: ReturnType<typeof sevenDaySeries>;
  attention?: boolean;
}) {
  return (
    <Card className={cn("operations-metric gap-3", attention && "operations-attention")}>
      <CardHeader className="flex items-center gap-2 font-medium text-muted-foreground text-sm">
        <Icon className={cn("size-4 shrink-0", attention && "text-orange-500")} aria-hidden />
        <span>{label}</span>
      </CardHeader>
      <CardContent className="flex items-end justify-between gap-3">
        <div className="min-w-0">
          <div className="font-mono font-semibold text-2xl tabular-nums tracking-tight md:text-3xl">
            {value === undefined ? "—" : new Intl.NumberFormat().format(value)}
          </div>
          <p className="mt-2 text-muted-foreground text-xs leading-relaxed">
            {value === undefined ? t("Waiting for data") : note}
          </p>
        </div>
        {series && (
          <ChartContainer
            aria-hidden="true"
            className="aspect-auto h-10 w-16 shrink-0 sm:w-24"
            config={{ count: { color: "var(--threatx-chart-tone)" } }}
          >
            <AreaChart data={series} margin={{ top: 4, bottom: 1, left: 2, right: 2 }}>
              <Area
                dataKey="count"
                type="monotone"
                stroke="var(--color-count)"
                fill="var(--color-count)"
                fillOpacity={0.12}
                strokeWidth={2}
                dot={{ r: 1.5, strokeWidth: 0 }}
                isAnimationActive={false}
              />
            </AreaChart>
          </ChartContainer>
        )}
      </CardContent>
    </Card>
  );
}

export function OperationsTasks({ tasks, relative }: { tasks: Task[]; relative: (ts?: number) => string }) {
  const visible = [...tasks]
    .sort((a, b) => {
      const byStatus = (taskOrder[a.status] ?? 4) - (taskOrder[b.status] ?? 4);
      return byStatus || (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0);
    })
    .slice(0, 5);
  return (
    <Card className="operations-panel gap-3">
      <CardHeader>
        <h2 className="operations-heading">{t("Mission queue")}</h2>
        <p className="text-muted-foreground text-sm">{t("Running and queued tasks appear first.")}</p>
        <CardAction>
          <Button variant="ghost" size="sm" asChild>
            <Link href="/function/tasks">
              {t("View tasks")} <ArrowUpRightIcon aria-hidden />
            </Link>
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent>
        {visible.length === 0 ? (
          <p className="rounded-lg border border-dashed px-4 py-8 text-center text-muted-foreground text-sm">
            {t("No tasks")}
          </p>
        ) : (
          <ul className="divide-y">
            {visible.map((task) => {
              const title = task.name?.trim() || task.description.trim() || task.id;
              const progress = task.goals_total ? Math.round((100 * (task.goals_met ?? 0)) / task.goals_total) : null;
              return (
                <li key={task.id}>
                  <Collapsible>
                    <CollapsibleTrigger asChild>
                      <Button
                        variant="ghost"
                        className="group h-auto min-h-14 w-full justify-start gap-3 rounded-none px-0 py-2 text-left hover:bg-transparent"
                      >
                        <span className="flex min-w-0 flex-1 flex-col items-start gap-1">
                          <span className="w-full whitespace-normal break-words font-medium">{title}</span>
                          <span className="flex w-full flex-wrap gap-x-3 gap-y-1 text-muted-foreground text-xs">
                            <span className="font-mono">#{task.id}</span>
                            {task.engine_mode && <span className="font-mono">{task.engine_mode}</span>}
                            <span>{relative(task.last_activity_unix ?? task.created_unix)}</span>
                          </span>
                        </span>
                        <StatusBadge domain="task" value={task.status} dot />
                        <ChevronDownIcon
                          className="shrink-0 text-muted-foreground transition-transform group-data-[state=open]:rotate-180 motion-reduce:transition-none"
                          aria-hidden
                        />
                      </Button>
                    </CollapsibleTrigger>
                    <CollapsibleContent className="space-y-3 pb-4">
                      <p className="break-words text-muted-foreground text-sm leading-relaxed">
                        {task.description || title}
                      </p>
                      {progress !== null && (
                        <div className="flex items-center gap-3 text-muted-foreground text-xs">
                          <span>{t("Goal progress")}</span>
                          <Progress aria-label={t("Goal progress")} value={progress} className="w-24" />
                          <span className="tabular-nums">
                            {task.goals_met ?? 0}/{task.goals_total}
                          </span>
                        </div>
                      )}
                      <Button variant="outline" size="sm" asChild>
                        <Link href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}>
                          {t("Open task")} <ArrowUpRightIcon aria-hidden />
                        </Link>
                      </Button>
                    </CollapsibleContent>
                  </Collapsible>
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

export function OperationsFindings({ findings }: { findings: Finding[] }) {
  const bySeverity = severityOrder
    .map((severity) => {
      const matching = findings.filter((entry) => entry.severity === severity);
      const categories = new Map<string, Finding[]>();
      for (const entry of matching) {
        const name = entry.vulnclass.trim() || t("Uncategorized");
        const entries = categories.get(name) ?? [];
        entries.push(entry);
        categories.set(name, entries);
      }
      return { severity, matching, categories: [...categories].sort(([a], [b]) => a.localeCompare(b)) };
    })
    .filter(({ matching }) => matching.length);
  return (
    <Card className="operations-panel gap-3">
      <CardHeader>
        <h2 className="operations-heading">{t("Finding triage")}</h2>
        <p className="text-muted-foreground text-sm">{t("Grouped by severity and category.")}</p>
        <CardAction>
          <Button variant="ghost" size="sm" asChild>
            <Link href="/function/findings">
              {t("Findings")} <ArrowUpRightIcon aria-hidden />
            </Link>
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent>
        {bySeverity.length === 0 ? (
          <p className="rounded-lg border border-dashed px-4 py-8 text-center text-muted-foreground text-sm">
            {t("No findings")}
          </p>
        ) : (
          <Accordion type="single" collapsible defaultValue={bySeverity[0].severity}>
            {bySeverity.map(({ severity, matching, categories }) => (
              <AccordionItem key={severity} value={severity}>
                <AccordionTrigger className="min-h-12 items-center gap-3 hover:no-underline">
                  <StatusBadge domain="severity" value={severity} dot />
                  <Badge variant="secondary">{matching.length}</Badge>
                </AccordionTrigger>
                <AccordionContent className="h-auto">
                  <ul className="divide-y">
                    {categories.slice(0, 5).map(([category, entries]) => (
                      <li key={category}>
                        <Collapsible>
                          <CollapsibleTrigger asChild>
                            <Button
                              variant="ghost"
                              className="group min-h-11 w-full justify-start gap-3 px-0 text-left hover:bg-transparent"
                            >
                              <span className="min-w-0 flex-1 truncate">{category}</span>
                              <Badge variant="outline">{entries.length}</Badge>
                              <ChevronDownIcon
                                className="shrink-0 text-muted-foreground transition-transform group-data-[state=open]:rotate-180 motion-reduce:transition-none"
                                aria-hidden
                              />
                            </Button>
                          </CollapsibleTrigger>
                          <CollapsibleContent className="grid gap-1 pb-2 ps-3">
                            {entries.slice(0, 5).map((entry) => (
                              <Link
                                key={entry.finding_id ?? entry.id}
                                href={`/function/findings/detail?id=${encodeURIComponent(entry.finding_id ?? entry.id)}`}
                                className="flex min-h-9 items-center rounded-sm text-muted-foreground"
                              >
                                <span className="truncate">
                                  {entry.name?.trim() || entry.summary || entry.vulnclass}
                                </span>
                              </Link>
                            ))}
                            {entries.length > 5 && (
                              <Link
                                href="/function/findings"
                                className="inline-flex min-h-9 items-center text-muted-foreground text-xs"
                              >
                                {t("{count} more…", { count: entries.length - 5 })}
                              </Link>
                            )}
                          </CollapsibleContent>
                        </Collapsible>
                      </li>
                    ))}
                  </ul>
                  {categories.length > 5 && (
                    <Link
                      href="/function/findings"
                      className="inline-flex min-h-11 items-center text-muted-foreground text-xs"
                    >
                      {t("{count} more…", { count: categories.length - 5 })}
                    </Link>
                  )}
                </AccordionContent>
              </AccordionItem>
            ))}
          </Accordion>
        )}
      </CardContent>
    </Card>
  );
}

export function OperationsTimeline({
  items,
  relative,
  live,
  demo,
}: {
  items: Activity[];
  relative: (ts?: string) => string;
  live: boolean;
  demo: boolean;
}) {
  const reduce = useReducedMotion();
  return (
    <Card className="operations-panel gap-4">
      <CardHeader>
        <h2 className="operations-heading">{t("Operational timeline")}</h2>
        <p className="text-muted-foreground text-sm">{t("Latest task activity")}</p>
        <CardAction>
          <Badge variant="outline" role="status" className="gap-1.5">
            <span
              className={cn(
                "size-1.5 rounded-full bg-muted-foreground",
                live && "bg-emerald-500 motion-safe:animate-pulse",
              )}
              aria-hidden
            />
            {demo ? t("Demo data") : live ? t("Live") : t("Periodic refresh")}
          </Badge>
        </CardAction>
      </CardHeader>
      <CardContent>
        {items.length === 0 ? (
          <p className="rounded-lg border border-dashed px-4 py-8 text-center text-muted-foreground text-sm">
            {t("No activity records")}
          </p>
        ) : (
          <ol className="ms-3 border-s">
            {items.map((entry) => {
              const Icon = entry.is_error ? CircleAlertIcon : entry.kind === "result" ? ClockIcon : ActivityIcon;
              const eventLabels: Partial<Record<Activity["kind"], string>> = {
                text: t("Task update"),
                tool_result: t("Tool result"),
                result: t("Run result"),
                thinking: t("Thinking"),
              };
              const label = entry.is_error
                ? t("Error")
                : entry.tool || eventLabels[entry.kind] || t(entry.kind).replaceAll("_", " ");
              return (
                <motion.li
                  key={entry.seq}
                  layout={reduce ? false : "position"}
                  initial={reduce ? false : { opacity: 0, y: 3 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.18 }}
                  className="relative min-w-0 py-2 ps-6 last:pb-0"
                >
                  <span
                    className={cn(
                      "absolute start-0 top-2 grid size-6 -translate-x-1/2 place-items-center rounded-full border bg-card text-muted-foreground rtl:translate-x-1/2",
                      entry.is_error && "text-destructive",
                    )}
                  >
                    <Icon className="size-3" aria-hidden />
                  </span>
                  <div className="flex min-w-0 items-center justify-between gap-3">
                    <span className="truncate font-medium text-sm">{label}</span>
                    <time
                      className="shrink-0 text-muted-foreground text-xs tabular-nums"
                      dateTime={entry.ts}
                      title={entry.ts}
                    >
                      {relative(entry.ts)}
                    </time>
                  </div>
                  <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs leading-relaxed">
                    {entry.summary || entry.worker}
                  </p>
                </motion.li>
              );
            })}
          </ol>
        )}
      </CardContent>
    </Card>
  );
}
