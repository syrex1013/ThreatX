"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { ArrowLeftIcon, PencilIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { EngagementFormSheet } from "@/app/(main)/function/engagements/_components/engagement-form";
import { CompaniesTab } from "@/app/(main)/function/engagements/detail/_tabs/companies-tab";
import { FindingsTab } from "@/app/(main)/function/engagements/detail/_tabs/findings-tab";
import { OverviewTab } from "@/app/(main)/function/engagements/detail/_tabs/overview-tab";
import { ProgramTab } from "@/app/(main)/function/engagements/detail/_tabs/program-tab";
import { TasksTab } from "@/app/(main)/function/engagements/detail/_tabs/tasks-tab";
import { CountPill } from "@/components/count-pill";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Company, Engagement, Finding, Task } from "@/lib/types";
import { refreshOnUIEvents } from "@/lib/ui-events";

const ENGAGEMENT_TABS = ["overview", "tasks", "findings", "companies", "program"] as const;

const ATTENTION = new Set(["pending", "in_progress", "confirmed"]);

function dateRangeText(engagement: Engagement): string {
  if (!engagement.starts_on && !engagement.ends_on) return "—";
  return `${engagement.starts_on ?? "—"} – ${engagement.ends_on ?? "—"}`;
}

function EngagementDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = Number(searchParams.get("id") ?? "");
  const [tab, setTab] = useQueryState("tab", "overview", ENGAGEMENT_TABS);
  const [engagement, setEngagement] = React.useState<Engagement | null>(null);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [engagements, setEngagements] = React.useState<Engagement[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [error, setError] = React.useState("");
  const [loaded, setLoaded] = React.useState(false);
  const [formOpen, setFormOpen] = React.useState(false);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [savingCompanies, setSavingCompanies] = React.useState(false);
  const [assigning, setAssigning] = React.useState(false);
  const findingsToastShown = React.useRef(false);

  const engagementsByID = React.useMemo(() => new Map(engagements.map((e) => [e.id, e])), [engagements]);

  const loadFindings = React.useCallback((memberTaskIds: Set<string>) => {
    api
      .findings()
      .then((rows) => {
        setFindings(rows.filter((f) => f.task_id != null && memberTaskIds.has(String(f.task_id))));
      })
      .catch(() => {
        setFindings([]);
        if (!findingsToastShown.current) {
          findingsToastShown.current = true;
          toast.error(t("Failed to load findings: {error}", { error: "findings" }));
        }
      });
  }, []);

  const refresh = React.useCallback(() => {
    if (!Number.isFinite(id) || id <= 0) {
      setError(t("Failed to load engagement"));
      setLoaded(true);
      return;
    }
    Promise.all([api.engagement(id), api.companies(), api.tasks(), api.engagements()])
      .then(([nextEngagement, nextCompanies, taskResult, nextEngagements]) => {
        setEngagement(nextEngagement);
        setCompanies(nextCompanies);
        setTasks(taskResult.tasks);
        setEngagements(nextEngagements);
        setError("");
        const memberIds = new Set(
          taskResult.tasks.filter((task) => task.engagement_id === id).map((task) => String(task.id)),
        );
        loadFindings(memberIds);
      })
      .catch((err) => {
        const message = (err as Error).message || t("Failed to load engagement");
        setError(message);
        toast.error(t("Failed to load engagement"));
      })
      .finally(() => setLoaded(true));
  }, [id, loadFindings]);

  React.useEffect(() => {
    refresh();
    const stopPolling = refreshOnUIEvents(["tasks", "findings", "engagements", "assets"], refresh, 5000, true);
    return stopPolling;
  }, [refresh]);

  const memberTasks = React.useMemo(() => tasks.filter((task) => task.engagement_id === id), [tasks, id]);
  const candidateTasks = React.useMemo(() => tasks.filter((task) => task.engagement_id !== id), [tasks, id]);

  React.useEffect(() => {
    if (engagement && !engagement.bug_bounty && tab === "program") {
      setTab("overview");
    }
  }, [engagement, tab, setTab]);

  async function confirmDelete() {
    if (!engagement) return;
    try {
      await api.deleteEngagement(engagement.id);
      router.push("/function/engagements");
      toast.success(t("Delete"));
    } catch (err) {
      toast.error(t("Delete failed: {error}", { error: (err as Error).message }));
    }
  }

  async function saveCompanies(companyIDs: number[]) {
    if (!engagement) return;
    setSavingCompanies(true);
    try {
      const saved = await api.setEngagementCompanies(engagement.id, companyIDs);
      setEngagement(saved);
      toast.success(t("Save"));
      refresh();
    } catch (err) {
      toast.error(t("Save failed: {error}", { error: (err as Error).message }));
      throw err;
    } finally {
      setSavingCompanies(false);
    }
  }

  async function moveSelectedTasks(taskIds: string[]) {
    if (!engagement || taskIds.length === 0) return;
    setAssigning(true);
    try {
      const result = await api.assignEngagementTasks(engagement.id, taskIds);
      toast.success(t("Moved {count} task(s)", { count: result.assigned }));
      refresh();
    } catch (err) {
      toast.error(t("Save failed: {error}", { error: (err as Error).message }));
      throw err;
    } finally {
      setAssigning(false);
    }
  }

  async function removeTask(taskId: string) {
    if (!engagement) return;
    try {
      await api.unassignEngagementTask(engagement.id, taskId);
      refresh();
    } catch (err) {
      toast.error(t("Delete failed: {error}", { error: (err as Error).message }));
    }
  }

  async function refetchProgram() {
    if (!engagement) return;
    try {
      const saved = await api.refetchEngagementProgram(engagement.id);
      setEngagement(saved);
      toast.success(t("Save"));
      refresh();
    } catch (err) {
      toast.error(t("Save failed: {error}", { error: (err as Error).message }));
    }
  }

  if (!loaded) {
    return <div className="p-4 text-muted-foreground text-sm lg:p-6">{t("Loading…")}</div>;
  }

  if (!engagement) {
    return (
      <div className="p-4 text-sm lg:p-6">
        <Link
          href="/function/engagements"
          className="mb-4 inline-flex items-center gap-1 text-muted-foreground hover:underline"
        >
          <ArrowLeftIcon className="size-3.5" />
          {t("Engagements")}
        </Link>
        <p className="text-destructive">{error || t("Failed to load engagement")}</p>
      </div>
    );
  }

  const runningCount = memberTasks.filter((task) => task.status === "running").length;
  const attentionCount = findings.filter((f) => ATTENTION.has(f.status)).length;
  const companyCount = engagement.company_ids.length;
  const hostCount = (engagement.program_hosts ?? []).length;
  const programError = Boolean(engagement.program_fetch_error);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-2">
          <Link
            href="/function/engagements"
            className="inline-flex items-center gap-1 text-muted-foreground text-sm hover:underline"
          >
            <ArrowLeftIcon className="size-3.5" />
            {t("Engagements")}
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            <h1 data-page-title="record" className="font-semibold text-xl tracking-tight">
              {engagement.name}
            </h1>
            <Badge variant={engagement.status === "active" ? "default" : "secondary"}>
              {engagement.status === "active" ? t("Active") : t("Archived")}
            </Badge>
          </div>
          <p className="text-muted-foreground text-sm">{dateRangeText(engagement)}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => setFormOpen(true)}>
            <PencilIcon data-icon="inline-start" />
            {t("Edit engagement")}
          </Button>
          <Button size="sm" variant="destructive" onClick={() => setDeleteOpen(true)}>
            <Trash2Icon data-icon="inline-start" />
            {t("Delete")}
          </Button>
        </div>
      </div>

      <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col gap-4">
        <TabsList aria-label={t("Engagements")} variant="line" className="min-w-max">
          <TabsTrigger value="overview" className="gap-1.5">
            {t("Overview")}
          </TabsTrigger>
          <TabsTrigger value="tasks" className="gap-1.5">
            {t("Tasks")}
            <CountPill count={runningCount} />
          </TabsTrigger>
          <TabsTrigger value="findings" className="gap-1.5">
            {t("Findings")}
            <CountPill count={attentionCount} />
          </TabsTrigger>
          <TabsTrigger value="companies" className="gap-1.5">
            {t("Companies")}
            <CountPill count={companyCount} />
          </TabsTrigger>
          {engagement.bug_bounty ? (
            <TabsTrigger value="program" className="gap-1.5">
              {t("Program")}
              {programError ? <CountPill count={1} tone="danger" /> : <CountPill count={hostCount} />}
            </TabsTrigger>
          ) : null}
        </TabsList>

        <TabsContent data-evidence-panel="" value="overview" className="mt-0">
          <OverviewTab engagement={engagement} memberTasks={memberTasks} findings={findings} companies={companies} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="tasks" className="mt-0">
          <TasksTab
            engagement={engagement}
            memberTasks={memberTasks}
            candidateTasks={candidateTasks}
            engagementsByID={engagementsByID}
            onRemoveTask={removeTask}
            onMoveSelectedTasks={moveSelectedTasks}
            assigning={assigning}
          />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="findings" className="mt-0">
          <FindingsTab findings={findings} memberTasks={memberTasks} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="companies" className="mt-0">
          <CompaniesTab
            engagement={engagement}
            companies={companies}
            onSaveCompanies={saveCompanies}
            savingCompanies={savingCompanies}
          />
        </TabsContent>
        {engagement.bug_bounty ? (
          <TabsContent data-evidence-panel="" value="program" className="mt-0">
            <ProgramTab engagement={engagement} onRefetchProgram={refetchProgram} />
          </TabsContent>
        ) : null}
      </Tabs>

      <EngagementFormSheet
        open={formOpen}
        onOpenChange={setFormOpen}
        engagement={engagement}
        companies={companies}
        onSaved={(saved) => {
          setEngagement(saved);
          refresh();
        }}
      />

      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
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

// useSearchParams must sit under a Suspense boundary for static export.
export default function EngagementDetailPage() {
  return (
    <React.Suspense fallback={<div className="p-4 text-muted-foreground text-sm lg:p-6">{t("Loading…")}</div>}>
      <EngagementDetailInner />
    </React.Suspense>
  );
}
