"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { ArrowLeftIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { EngagementFormSheet } from "@/app/(main)/function/engagements/_components/engagement-form";
import { CompanyPicker, companyScopeSummary } from "@/app/(main)/function/tasks/page";
import { StatusBadge } from "@/components/status-badge";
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
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Company, Engagement, Task } from "@/lib/types";

function dateRangeText(engagement: Engagement): string {
  if (!engagement.starts_on && !engagement.ends_on) return "—";
  return `${engagement.starts_on ?? "—"} – ${engagement.ends_on ?? "—"}`;
}

function EngagementDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = Number(searchParams.get("id") ?? "");
  const [engagement, setEngagement] = React.useState<Engagement | null>(null);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [engagements, setEngagements] = React.useState<Engagement[]>([]);
  const [error, setError] = React.useState("");
  const [loaded, setLoaded] = React.useState(false);
  const [formOpen, setFormOpen] = React.useState(false);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [manageCompaniesOpen, setManageCompaniesOpen] = React.useState(false);
  const [draftCompanyIDs, setDraftCompanyIDs] = React.useState<number[]>([]);
  const [addTasksOpen, setAddTasksOpen] = React.useState(false);
  const [selectedTaskIDs, setSelectedTaskIDs] = React.useState<string[]>([]);
  const [savingCompanies, setSavingCompanies] = React.useState(false);
  const [assigning, setAssigning] = React.useState(false);

  const companiesByID = React.useMemo(() => new Map(companies.map((c) => [c.id, c])), [companies]);
  const engagementsByID = React.useMemo(() => new Map(engagements.map((e) => [e.id, e])), [engagements]);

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
      })
      .catch((err) => {
        const message = (err as Error).message || t("Failed to load engagement");
        setError(message);
        toast.error(t("Failed to load engagement"));
      })
      .finally(() => setLoaded(true));
  }, [id]);

  React.useEffect(() => {
    refresh();
  }, [refresh]);

  const memberTasks = React.useMemo(() => tasks.filter((task) => task.engagement_id === id), [tasks, id]);
  const candidateTasks = React.useMemo(() => tasks.filter((task) => task.engagement_id !== id), [tasks, id]);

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

  async function saveCompanies() {
    if (!engagement) return;
    setSavingCompanies(true);
    try {
      const saved = await api.setEngagementCompanies(engagement.id, draftCompanyIDs);
      setEngagement(saved);
      setManageCompaniesOpen(false);
      toast.success(t("Save"));
      refresh();
    } catch (err) {
      toast.error(t("Save failed: {error}", { error: (err as Error).message }));
    } finally {
      setSavingCompanies(false);
    }
  }

  async function moveSelectedTasks() {
    if (!engagement || selectedTaskIDs.length === 0) return;
    setAssigning(true);
    try {
      const result = await api.assignEngagementTasks(engagement.id, selectedTaskIDs);
      toast.success(t("Moved {count} task(s)", { count: result.assigned }));
      setAddTasksOpen(false);
      setSelectedTaskIDs([]);
      refresh();
    } catch (err) {
      toast.error(t("Save failed: {error}", { error: (err as Error).message }));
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

  const linkedCompanies = engagement.company_ids
    .map((companyID) => companiesByID.get(companyID))
    .filter((c): c is Company => !!c);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4 p-4 lg:p-6">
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
            <h1 className="font-semibold text-xl tracking-tight">{engagement.name}</h1>
            <Badge variant={engagement.status === "active" ? "default" : "secondary"}>
              {engagement.status === "active" ? t("Active") : t("Archived")}
            </Badge>
          </div>
          <p className="text-muted-foreground text-sm">{dateRangeText(engagement)}</p>
          {engagement.hackerone_username ? (
            <p className="text-muted-foreground text-sm">
              {t("HackerOne username")}: @{engagement.hackerone_username}
            </p>
          ) : null}
          {engagement.description ? <p className="max-w-3xl text-sm">{engagement.description}</p> : null}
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

      {engagement.bug_bounty ? (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
            <CardTitle className="text-base">{t("Bug bounty program")}</CardTitle>
            <Button size="sm" variant="outline" onClick={() => void refetchProgram()}>
              {t("Refetch program")}
            </Button>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            <p>
              {t("Platform")}: {engagement.program_platform || "—"}
            </p>
            {engagement.program_url ? (
              <p>
                <a href={engagement.program_url} target="_blank" rel="noopener noreferrer" className="hover:underline">
                  {engagement.program_url}
                </a>
              </p>
            ) : null}
            {engagement.hackerone_username ? (
              <p className="text-muted-foreground">
                {t("HackerOne username")}: @{engagement.hackerone_username}
              </p>
            ) : null}
            {engagement.bugcrowd_username ? (
              <p className="text-muted-foreground">
                {t("Bugcrowd username")}: @{engagement.bugcrowd_username}
              </p>
            ) : null}
            <p className="text-muted-foreground">
              {t("In-scope hosts")} ({(engagement.program_hosts ?? []).length}):{" "}
              {(engagement.program_hosts ?? []).slice(0, 20).join(", ") || "—"}
            </p>
            {engagement.program_fetched_at ? (
              <p className="text-muted-foreground">
                {t("Program fetched at")} {engagement.program_fetched_at}
                {engagement.program_fetch_error ? (
                  <span className="text-destructive"> — {engagement.program_fetch_error}</span>
                ) : null}
              </p>
            ) : engagement.program_fetch_error ? (
              <p className="text-destructive">{engagement.program_fetch_error}</p>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
          <CardTitle className="text-base">{t("Companies")}</CardTitle>
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              setDraftCompanyIDs([...(engagement.company_ids ?? [])]);
              setManageCompaniesOpen(true);
            }}
          >
            {t("Manage companies")}
          </Button>
        </CardHeader>
        <CardContent>
          {linkedCompanies.length === 0 ? (
            <p className="text-muted-foreground text-sm">—</p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {linkedCompanies.map((company) => (
                <Badge key={company.id} variant="secondary" className="max-w-full whitespace-normal">
                  <span className="font-medium">{company.name}</span>
                  <span className="ml-1 font-normal text-muted-foreground">· {companyScopeSummary(company)}</span>
                </Badge>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
          <CardTitle className="text-base">{t("Tasks")}</CardTitle>
          <Button
            size="sm"
            onClick={() => {
              setSelectedTaskIDs([]);
              setAddTasksOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            {t("Add tasks")}
          </Button>
        </CardHeader>
        <CardContent className="space-y-2">
          {memberTasks.length === 0 ? (
            <p className="text-muted-foreground text-sm">—</p>
          ) : (
            memberTasks.map((task) => (
              <div key={task.id} className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
                <button
                  type="button"
                  className="flex min-w-0 flex-1 items-center gap-2 text-left"
                  onClick={() => router.push(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`)}
                >
                  <StatusBadge domain="task" value={task.status} dot />
                  <span className="truncate font-medium text-sm hover:underline">
                    {task.name?.trim() || task.description}
                  </span>
                </button>
                <Button size="sm" variant="ghost" onClick={() => void removeTask(task.id)}>
                  {t("Remove")}
                </Button>
              </div>
            ))
          )}
        </CardContent>
      </Card>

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

      <Dialog open={manageCompaniesOpen} onOpenChange={setManageCompaniesOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("Manage companies")}</DialogTitle>
            <DialogDescription>{t("Linked companies")}</DialogDescription>
          </DialogHeader>
          <CompanyPicker companies={companies} value={draftCompanyIDs} onValueChange={setDraftCompanyIDs} />
          <DialogFooter>
            <Button variant="outline" onClick={() => setManageCompaniesOpen(false)}>
              {t("Cancel")}
            </Button>
            <Button disabled={savingCompanies} onClick={() => void saveCompanies()}>
              {t("Save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={addTasksOpen} onOpenChange={setAddTasksOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("Add tasks")}</DialogTitle>
            <DialogDescription>{t("Move selected tasks")}</DialogDescription>
          </DialogHeader>
          <div className="max-h-80 space-y-2 overflow-y-auto">
            {candidateTasks.length === 0 ? (
              <p className="text-muted-foreground text-sm">—</p>
            ) : (
              candidateTasks.map((task) => {
                const checked = selectedTaskIDs.includes(task.id);
                const current =
                  task.engagement_id != null
                    ? (engagementsByID.get(task.engagement_id)?.name ?? `#${task.engagement_id}`)
                    : t("Unassigned");
                return (
                  <div key={task.id} className="flex items-start gap-3 rounded-md border px-3 py-2">
                    <Checkbox
                      id={`add-task-${task.id}`}
                      checked={checked}
                      onCheckedChange={(next) => {
                        setSelectedTaskIDs((prev) =>
                          next ? [...prev, task.id] : prev.filter((item) => item !== task.id),
                        );
                      }}
                    />
                    <label htmlFor={`add-task-${task.id}`} className="min-w-0 flex-1 cursor-pointer">
                      <span className="block truncate font-medium text-sm">
                        {task.name?.trim() || task.description}
                      </span>
                      <span className="text-muted-foreground text-xs">{current}</span>
                    </label>
                  </div>
                );
              })
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAddTasksOpen(false)}>
              {t("Cancel")}
            </Button>
            <Button disabled={assigning || selectedTaskIDs.length === 0} onClick={() => void moveSelectedTasks()}>
              {t("Move selected tasks")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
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
