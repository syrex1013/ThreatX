"use client";

import Link from "next/link";

import { StatusBadge } from "@/components/status-badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import type { Finding, Task } from "@/lib/types";

export function FindingsTab({ findings, memberTasks }: { findings: Finding[]; memberTasks: Task[] }) {
  const tasksByID = new Map(memberTasks.map((task) => [String(task.id), task]));
  const sorted = [...findings].sort((a, b) => Date.parse(b.ts || "") - Date.parse(a.ts || ""));

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base">{t("Findings")}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        {sorted.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No findings yet")}</p>
        ) : (
          sorted.map((finding) => {
            const id = finding.finding_id || finding.id;
            const task = finding.task_id ? tasksByID.get(String(finding.task_id)) : undefined;
            return (
              <div key={id} className="flex flex-wrap items-center justify-between gap-3 rounded-md border px-3 py-2">
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <StatusBadge domain="severity" value={finding.severity} dot />
                  <Link
                    href={`/function/findings/detail?id=${encodeURIComponent(id)}`}
                    className="min-w-0 truncate font-medium text-sm hover:underline"
                  >
                    {finding.name?.trim() || finding.vulnclass}
                  </Link>
                  <StatusBadge domain="finding" value={finding.status} dot />
                </div>
                <div className="flex items-center gap-3 text-muted-foreground text-xs">
                  {finding.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${encodeURIComponent(finding.task_id)}`}
                      className="hover:underline"
                    >
                      {task?.name?.trim() || task?.description || finding.task_id}
                    </Link>
                  ) : null}
                  <span className="tabular-nums">{finding.ts || "—"}</span>
                </div>
              </div>
            );
          })
        )}
      </CardContent>
    </Card>
  );
}
