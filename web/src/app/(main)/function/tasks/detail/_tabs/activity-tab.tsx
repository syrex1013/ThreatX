"use client";

import * as React from "react";

import Link from "next/link";

import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";

import { DataTableShell } from "@/components/data-table-shell";
import { MetricStrip } from "@/components/metric-strip";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type { CommandRecord } from "@/lib/types";

function toolInput(raw: string): string {
  try {
    const obj = JSON.parse(raw);
    if (obj && typeof obj.command === "string") return obj.command;
    return JSON.stringify(obj, null, 2);
  } catch {
    return raw;
  }
}

function truncate(s: string, maxLen: number): string {
  const first = s.split("\n")[0];
  if (first.length <= maxLen) return first;
  return `${first.slice(0, maxLen)}…`;
}

export function ActivityTab({ taskId }: { taskId: string }) {
  const [page, setPage] = React.useState(1);
  const [rows, setRows] = React.useState<CommandRecord[]>([]);
  const [total, setTotal] = React.useState(0);
  const [stats, setStats] = React.useState<{ tool: string; total: number }[]>([]);
  const size = 50;

  React.useEffect(() => {
    let alive = true;
  void api
      .commands({ task: taskId, page, size })
      .then((r) => {
        if (!alive) return;
        setRows(r.commands ?? []);
        setTotal(r.total ?? 0);
      })
      .catch(() => {
        if (!alive) return;
        setRows([]);
        setTotal(0);
      });
    return () => {
      alive = false;
    };
  }, [taskId, page]);

  React.useEffect(() => {
    let alive = true;
  void api
      .commandStats({ task: taskId })
      .then((r) => {
        if (!alive) return;
        setStats((r.stats ?? []).map((s) => ({ tool: s.tool, total: s.total })));
      })
      .catch(() => alive && setStats([]));
    return () => {
      alive = false;
    };
  }, [taskId]);

  const pages = Math.max(1, Math.ceil(total / size));

  return (
    <div className="flex flex-col gap-4">
      <MetricStrip
        metrics={stats.slice(0, 4).map((s) => ({
          label: s.tool,
          value: s.total,
        }))}
      />
      <DataTableShell
        toolbar={
          <span className="text-muted-foreground text-sm">
            {t("{count} commands", { count: total })}
          </span>
        }
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("Time")}</TableHead>
              <TableHead>{t("Tool")}</TableHead>
              <TableHead>{t("Input")}</TableHead>
              <TableHead className="text-right">{t("Status")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((row) => (
              <TableRow key={row.id} className="border-s-2 border-[var(--workspace-accent)]">
                <TableCell className="whitespace-nowrap text-xs tabular-nums">
                  {formatShortDateTime(row.created_at)}
                </TableCell>
                <TableCell className="font-mono text-xs">{row.tool}</TableCell>
                <TableCell className="max-w-md truncate font-mono text-xs" title={toolInput(row.command)}>
                  {truncate(toolInput(row.command), 80)}
                </TableCell>
                <TableCell className="text-right text-xs">{row.is_error ? t("Error") : t("OK")}</TableCell>
              </TableRow>
            ))}
            {rows.length === 0 && (
              <TableRow>
                <TableCell colSpan={4} className="text-center text-muted-foreground text-sm">
                  {t("No commands yet")}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </DataTableShell>
      <div className="flex items-center justify-between gap-2">
        <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
          <ChevronLeftIcon className="size-4" />
        </Button>
        <span className="text-muted-foreground text-sm">
          {t("Page {page} of {pages}", { page, pages })}
        </span>
        <Button variant="outline" size="sm" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>
          <ChevronRightIcon className="size-4" />
        </Button>
        <Button asChild variant="link" size="sm" className="ml-auto">
          <Link href={`/function/commands?task=${encodeURIComponent(taskId)}`}>{t("Open full command log")}</Link>
        </Button>
      </div>
    </div>
  );
}