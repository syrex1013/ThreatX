"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { PencilIcon, PlusIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { ReportFormSheet, type ReportPreselect } from "@/app/(main)/function/reports/_components/report-form";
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
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Engagement, Report, Task } from "@/lib/types";
import { refreshOnUIEvents } from "@/lib/ui-events";

export default function ReportsPage() {
  const router = useRouter();
  const [reports, setReports] = React.useState<Report[]>([]);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [engagements, setEngagements] = React.useState<Engagement[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [formOpen, setFormOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<Report | null>(null);
  const [preselect, setPreselect] = React.useState<ReportPreselect | null>(null);
  const [deleting, setDeleting] = React.useState<Report | null>(null);

  const tasksByID = React.useMemo(() => new Map(tasks.map((task) => [String(task.id), task])), [tasks]);
  const engagementsByID = React.useMemo(() => new Map(engagements.map((eng) => [eng.id, eng])), [engagements]);

  const refresh = React.useCallback(() => {
    return Promise.all([api.reports(), api.tasks(), api.engagements()])
      .then(([nextReports, nextTasks, nextEngagements]) => {
        setReports(nextReports);
        setTasks(nextTasks.tasks);
        setEngagements(nextEngagements);
      })
      .catch((error) => {
        toast.error(t("Failed to load reports"));
        console.error(error);
      })
      .finally(() => setLoaded(true));
  }, []);

  React.useEffect(() => {
    void refresh();
    const params = new URLSearchParams(window.location.search);
    const taskParam = params.get("task");
    const engagementParam = params.get("engagement");
    if (taskParam) {
      setPreselect({ taskId: taskParam });
      setFormOpen(true);
    } else if (engagementParam) {
      const id = Number(engagementParam);
      if (Number.isFinite(id) && id > 0) {
        setPreselect({ engagementId: id });
        setFormOpen(true);
      }
    }
  }, [refresh]);

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return reports;
    return reports.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.target_name.toLowerCase().includes(q) ||
        item.client_name.toLowerCase().includes(q),
    );
  }, [reports, search]);

  function scopeLabel(report: Report): string {
    if (report.scope_kind === "task" && report.task_id != null) {
      const task = tasksByID.get(String(report.task_id));
      return task ? task.name?.trim() || task.description : `#${report.task_id}`;
    }
    if (report.scope_kind === "engagement" && report.engagement_id != null) {
      return engagementsByID.get(report.engagement_id)?.name ?? `#${report.engagement_id}`;
    }
    return "—";
  }

  React.useEffect(() => refreshOnUIEvents(["reports", "tasks", "engagements"], refresh, 5000), [refresh]);

  async function confirmDelete() {
    if (!deleting) return;
    try {
      await api.deleteReport(deleting.id);
      toast.success(t("Delete"));
      setDeleting(null);
      void refresh();
    } catch (error) {
      toast.error(t("Delete failed: {error}", { error: (error as Error).message }));
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col p-4 lg:p-6">
      <div className="workspace-pagebar mb-4 flex flex-wrap items-center justify-between gap-3">
        <h1 data-page-title="workspace" className="font-semibold text-xl tracking-tight">
          {t("Reports")}
        </h1>
        <Button
          size="sm"
          onClick={() => {
            setEditing(null);
            setPreselect(null);
            setFormOpen(true);
          }}
        >
          <PlusIcon data-icon="inline-start" />
          {t("New report")}
        </Button>
      </div>

      <div className="mb-3 flex items-center gap-2">
        <div className="relative max-w-sm flex-1">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="h-9 pl-8"
            placeholder={t("Search reports")}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
        <div className="min-h-0 flex-1 overflow-auto">
          <Table>
            <TableHeader className="sticky top-0 z-10 bg-card">
              <TableRow>
                <TableHead>{t("Title")}</TableHead>
                <TableHead>{t("Scope")}</TableHead>
                <TableHead className="w-28 text-right">{t("Findings")}</TableHead>
                <TableHead>{t("Status")}</TableHead>
                <TableHead>{t("Updated")}</TableHead>
                <TableHead className="w-36 text-right">{t("Actions")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((report) => (
                <TableRow key={report.id}>
                  <TableCell>
                    <Link href={`/function/reports/detail?id=${report.id}`} className="font-medium hover:underline">
                      {report.title}
                    </Link>
                    {report.target_name ? (
                      <div className="text-muted-foreground text-xs">{report.target_name}</div>
                    ) : null}
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant="secondary">{report.scope_kind === "task" ? t("Task") : t("Engagement")}</Badge>
                      <span className="max-w-[14rem] truncate text-sm" title={scopeLabel(report)}>
                        {scopeLabel(report)}
                      </span>
                    </div>
                  </TableCell>
                  <TableCell className="text-right text-sm tabular-nums">{report.finding_count}</TableCell>
                  <TableCell>
                    <Badge variant={report.status === "final" ? "default" : "secondary"}>
                      {report.status === "final" ? t("Final") : t("Draft")}
                    </Badge>
                  </TableCell>
                  <TableCell className="text-muted-foreground text-sm">{report.updated_at}</TableCell>
                  <TableCell className="text-right">
                    <div className="flex items-center justify-end gap-1.5">
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-7"
                        aria-label={t("Edit report")}
                        onClick={() => {
                          setEditing(report);
                          setFormOpen(true);
                        }}
                      >
                        <PencilIcon className="size-3.5" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-7 text-muted-foreground hover:text-destructive"
                        aria-label={t("Delete")}
                        onClick={() => setDeleting(report)}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
              {loaded && filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground text-sm">
                    {t("No reports yet.")}
                  </TableCell>
                </TableRow>
              )}
              {!loaded && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground text-sm">
                    {t("Loading…")}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </div>
      </Card>

      <ReportFormSheet
        open={formOpen}
        onOpenChange={setFormOpen}
        report={editing}
        tasks={tasks}
        engagements={engagements}
        preselect={preselect}
        onSaved={(saved) => {
          if (editing) {
            void refresh();
          } else {
            router.push(`/function/reports/detail?id=${saved.id}`);
          }
        }}
      />

      <AlertDialog open={deleting != null} onOpenChange={(open) => !open && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Delete report?")}</AlertDialogTitle>
            <AlertDialogDescription>{t("This report will be permanently deleted.")}</AlertDialogDescription>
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
