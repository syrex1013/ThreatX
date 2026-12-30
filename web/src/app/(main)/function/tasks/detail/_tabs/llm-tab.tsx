"use client";

import * as React from "react";

import Link from "next/link";

import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";

import { DataTableShell } from "@/components/data-table-shell";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type { LLMRecordItem } from "@/lib/types";

import { OverviewTab } from "./overview-tab";

export function LlmTab({ taskId }: { taskId: string }) {
  const [page, setPage] = React.useState(1);
  const [rows, setRows] = React.useState<LLMRecordItem[]>([]);
  const [total, setTotal] = React.useState(0);
  const size = 25;

  React.useEffect(() => {
    let alive = true;
  void api
      .llmRecords({ task: taskId, page, size })
      .then((r) => {
        if (!alive) return;
        setRows(r.records ?? []);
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

  const pages = Math.max(1, Math.ceil(total / size));

  return (
    <div className="flex flex-col gap-6">
      <OverviewTab taskId={taskId} mode="llm" />
      <DataTableShell
        toolbar={
          <span className="text-muted-foreground text-sm">{t("LLM call records ({count})", { count: total })}</span>
        }
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("Time")}</TableHead>
              <TableHead>{t("Agent")}</TableHead>
              <TableHead>{t("Model")}</TableHead>
              <TableHead className="text-right">{t("Input")}</TableHead>
              <TableHead className="text-right">{t("Output")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((row) => (
              <TableRow key={row.id}>
                <TableCell className="whitespace-nowrap text-xs">{formatShortDateTime(row.ts)}</TableCell>
                <TableCell className="text-xs">{row.worker || "—"}</TableCell>
                <TableCell className="max-w-[12rem] truncate font-mono text-xs" title={row.model}>
                  {row.model}
                </TableCell>
                <TableCell className="text-right text-xs tabular-nums">{row.input_tokens ?? "—"}</TableCell>
                <TableCell className="text-right text-xs tabular-nums">{row.output_tokens ?? "—"}</TableCell>
              </TableRow>
            ))}
            {rows.length === 0 && (
              <TableRow>
                <TableCell colSpan={5} className="text-center text-muted-foreground text-sm">
                  {t("No LLM records")}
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
          <Link href={`/function/llm-records?task=${encodeURIComponent(taskId)}`}>{t("Open LLM records")}</Link>
        </Button>
      </div>
    </div>
  );
}