"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { ArrowLeftIcon, PencilIcon, PrinterIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { ReportFormSheet } from "@/app/(main)/function/reports/_components/report-form";
import { ReportView } from "@/app/(main)/function/reports/_components/report-view";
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
import { t } from "@/i18n";
import { api, downloadText } from "@/lib/api";
import type { Engagement, Finding, Report, Task } from "@/lib/types";
import { refreshOnUIEvents } from "@/lib/ui-events";

function ReportDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const idParam = searchParams.get("id");
  const id = idParam ? Number(idParam) : Number.NaN;

  const [report, setReport] = React.useState<Report | null>(null);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [engagements, setEngagements] = React.useState<Engagement[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [formOpen, setFormOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);

  const refresh = React.useCallback(() => {
    if (!Number.isFinite(id) || id <= 0) {
      setLoaded(true);
      return;
    }
    return api
      .reportDetail(id)
      .then((r) => {
        setReport(r.report);
        setFindings(r.findings);
      })
      .catch((error) => {
        toast.error(t("Failed to load report"));
        console.error(error);
      })
      .finally(() => setLoaded(true));
  }, [id]);

  React.useEffect(() => {
    void refresh();
    Promise.all([api.tasks(), api.engagements()])
      .then(([nextTasks, nextEngagements]) => {
        setTasks(nextTasks.tasks);
        setEngagements(nextEngagements);
      })
      .catch(() => undefined);
  }, [refresh]);

  React.useEffect(() => {
    if (formOpen) return;
    return refreshOnUIEvents(["reports", "findings"], refresh, 5000);
  }, [formOpen, refresh]);

  async function confirmDelete() {
    if (!report) return;
    try {
      await api.deleteReport(report.id);
      toast.success(t("Delete"));
      router.push("/function/reports");
    } catch (error) {
      toast.error(t("Delete failed: {error}", { error: (error as Error).message }));
    }
  }

  async function downloadMarkdown() {
    if (!report) return;
    try {
      await downloadText(`/reports/${report.id}/markdown`, `report-${report.id}.md`);
    } catch (error) {
      toast.error(t("Download failed: {error}", { error: (error as Error).message }));
    }
  }

  if (!loaded) {
    return <div className="p-4 text-muted-foreground text-sm lg:p-6">{t("Loading…")}</div>;
  }
  if (!report) {
    return (
      <div className="p-4 lg:p-6">
        <p className="text-muted-foreground text-sm">{t("Report not found")}</p>
        <Button variant="outline" size="sm" className="mt-3" onClick={() => router.push("/function/reports")}>
          <ArrowLeftIcon data-icon="inline-start" />
          {t("Reports")}
        </Button>
      </div>
    );
  }

  const scopeLabel =
    report.scope_kind === "task" && report.task_id != null
      ? (tasks.find((task) => String(task.id) === String(report.task_id))?.name?.trim() ??
        tasks.find((task) => String(task.id) === String(report.task_id))?.description ??
        `#${report.task_id}`)
      : report.scope_kind === "engagement" && report.engagement_id != null
        ? (engagements.find((eng) => eng.id === report.engagement_id)?.name ?? `#${report.engagement_id}`)
        : "—";

  return (
    <div className="min-h-0 flex-1 overflow-y-auto bg-muted/40 p-4 lg:p-6">
      <div className="mx-auto max-w-4xl">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3 print:hidden">
          <div className="flex min-w-0 items-center gap-3">
            <Button variant="ghost" size="icon" className="size-8 shrink-0" asChild>
              <Link href="/function/reports" aria-label={t("Reports")}>
                <ArrowLeftIcon className="size-4" />
              </Link>
            </Button>
            <div className="min-w-0">
              <h1 data-page-title="record" className="truncate font-semibold text-lg tracking-tight">
                {report.title}
              </h1>
              <div className="flex flex-wrap items-center gap-1.5 text-muted-foreground text-xs">
                <Badge variant="secondary">{report.scope_kind === "task" ? t("Task") : t("Engagement")}</Badge>
                <span className="max-w-[16rem] truncate" title={scopeLabel}>
                  {scopeLabel}
                </span>
                <span>·</span>
                <span>{report.updated_at}</span>
                <Badge variant={report.status === "final" ? "default" : "secondary"}>
                  {report.status === "final" ? t("Final") : t("Draft")}
                </Badge>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => setFormOpen(true)}>
              <PencilIcon data-icon="inline-start" />
              {t("Edit report")}
            </Button>
            <Button variant="outline" size="sm" onClick={() => void downloadMarkdown()}>
              {t("Download .md")}
            </Button>
            <Button variant="outline" size="sm" onClick={() => window.print()}>
              <PrinterIcon data-icon="inline-start" />
              {t("Print / PDF")}
            </Button>
            <Button
              variant="ghost"
              size="sm"
              className="text-muted-foreground hover:text-destructive"
              onClick={() => setDeleting(true)}
            >
              <Trash2Icon data-icon="inline-start" />
              {t("Delete")}
            </Button>
          </div>
        </div>

        <ReportView report={report} findings={findings} />
      </div>

      <ReportFormSheet
        open={formOpen}
        onOpenChange={(open) => {
          setFormOpen(open);
          if (!open) void refresh();
        }}
        report={report}
        tasks={tasks}
        engagements={engagements}
        onSaved={(saved) => {
          setReport(saved);
          void refresh();
        }}
      />

      <AlertDialog open={deleting} onOpenChange={setDeleting}>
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

// useSearchParams must sit under a Suspense boundary for static export.
export default function ReportDetailPage() {
  return (
    <React.Suspense fallback={<div className="p-4 text-muted-foreground text-sm lg:p-6">{t("Loading…")}</div>}>
      <ReportDetailInner />
    </React.Suspense>
  );
}
