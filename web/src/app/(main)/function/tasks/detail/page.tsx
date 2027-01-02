"use client";

import * as React from "react";

import dynamic from "next/dynamic";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import {
  ArchiveIcon,
  ArrowLeftIcon,
  BrainIcon,
  CheckIcon,
  CircleAlertIcon,
  PauseIcon,
  PlayIcon,
  RotateCcwIcon,
} from "lucide-react";
import { toast } from "sonner";

import { NotificationMenu } from "@/components/notification-menu";
import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { unreadNotificationsForTask, useOperatorNotifications } from "@/lib/operator-notifications";
import { setVisibleInterval } from "@/lib/polling";
import type { LLMProfile, Task } from "@/lib/types";

const SessionsTab = dynamic(() => import("./_tabs/sessions-tab").then((m) => ({ default: m.SessionsTab })), {
  ssr: false,
  loading: () => null,
});
const OverviewTab = dynamic(() => import("./_tabs/overview-tab").then((m) => ({ default: m.OverviewTab })), {
  ssr: false,
  loading: () => null,
});
const GraphTab = dynamic(() => import("./_tabs/graph-tab").then((m) => ({ default: m.GraphTab })), {
  ssr: false,
  loading: () => null,
});
const BroadcastTab = dynamic(() => import("./_tabs/broadcast-tab").then((m) => ({ default: m.BroadcastTab })), {
  ssr: false,
  loading: () => null,
});
const FindingsTab = dynamic(() => import("./_tabs/findings-tab").then((m) => ({ default: m.FindingsTab })), {
  ssr: false,
  loading: () => null,
});
const RetestsTab = dynamic(() => import("./_tabs/retests-tab").then((m) => ({ default: m.RetestsTab })), {
  ssr: false,
  loading: () => null,
});
const OffensiveTab = dynamic(() => import("./_tabs/offensive-tab").then((m) => ({ default: m.OffensiveTab })), {
  ssr: false,
  loading: () => null,
});
const AssetsTab = dynamic(() => import("./_tabs/assets-tab").then((m) => ({ default: m.AssetsTab })), {
  ssr: false,
  loading: () => null,
});
const CredentialsTab = dynamic(() => import("./_tabs/credentials-tab").then((m) => ({ default: m.CredentialsTab })), {
  ssr: false,
  loading: () => null,
});
const CoverageGraphTab = dynamic(
  () => import("./_tabs/coverage-graph-tab").then((m) => ({ default: m.CoverageGraphTab })),
  { ssr: false, loading: () => null },
);
const InterceptTab = dynamic(() => import("./_tabs/intercept-tab").then((m) => ({ default: m.InterceptTab })), {
  ssr: false,
  loading: () => null,
});
const ReportTab = dynamic(() => import("./_tabs/report-tab").then((m) => ({ default: m.ReportTab })), {
  ssr: false,
  loading: () => null,
});
const ActivityTab = dynamic(() => import("./_tabs/activity-tab").then((m) => ({ default: m.ActivityTab })), {
  ssr: false,
  loading: () => null,
});
const LlmTab = dynamic(() => import("./_tabs/llm-tab").then((m) => ({ default: m.LlmTab })), {
  ssr: false,
  loading: () => null,
});
const ScopeTab = dynamic(() => import("./_tabs/scope-tab").then((m) => ({ default: m.ScopeTab })), {
  ssr: false,
  loading: () => null,
});
const DualGraphTab = dynamic(() => import("./_tabs/dual-graph-tab").then((m) => ({ default: m.DualGraphTab })), {
  ssr: false,
  loading: () => null,
});
const MemoryTab = dynamic(() => import("./_tabs/memory-tab").then((m) => ({ default: m.MemoryTab })), {
  ssr: false,
  loading: () => null,
});
const RepeaterTab = dynamic(() => import("./_tabs/repeater-tab").then((m) => ({ default: m.RepeaterTab })), {
  ssr: false,
  loading: () => null,
});

const TABS = [
  { value: "sessions", label: t("Sessions") },
  { value: "overview", label: t("Overview") },
  { value: "scope", label: t("Scope & goals") },
  { value: "activity", label: t("Activity") },
  { value: "llm", label: t("LLM usage") },
  { value: "graph", label: t("Exploration graph") },
  { value: "broadcast", label: t("Broadcast") },
  { value: "findings", label: t("Findings") },
  { value: "retests", label: t("Retests") },
  { value: "offense", label: t("Offense") },
  { value: "assets", label: t("Test assets") },
  { value: "credentials", label: t("Credentials") },
  { value: "coverage", label: t("Asset coverage") },
  { value: "dualgraph", label: t("Dual graph") },
  { value: "repeater", label: t("Repeater") },
  { value: "memory", label: t("Memory inspector") },
  { value: "intercept", label: t("Interception approval") },
  { value: "report", label: t("Report") },
];

function taskProfileIDs(task: Task): string[] {
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.map(String);
  }
  return task.llm_profile_id ? [String(task.llm_profile_id)] : [];
}

function TaskLLMControl({ task, profiles, onUpdated }: { task: Task; profiles: LLMProfile[]; onUpdated: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [profileIDs, setProfileIDs] = React.useState<string[]>(() => taskProfileIDs(task));
  const [llmRotate, setLLMRotate] = React.useState(task.llm_rotate ?? false);
  const [activeProfileID, setActiveProfileID] = React.useState(
    task.active_llm_profile_id ? String(task.active_llm_profile_id) : (taskProfileIDs(task)[0] ?? ""),
  );
  const [saving, setSaving] = React.useState(false);
  const popoverContentRef = React.useRef<HTMLDivElement>(null);

  const chain = taskProfileIDs(task);
  const exhausted = task.llm_failover_state === "chain_exhausted";
  // The chain can be edited in any state, terminal included: after the task ends the main agent conversation still uses this chain,
  // and a broken model on it must be replaceable, or a completed task could no longer be interacted with.
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // A null active profile on an exhausted, non-empty chain is a persisted end
  // cursor. Keep the status display honest; choosing the first profile is only
  // the editor's reset draft and does not mean it is currently active.
  let activeID = chain[0] ?? "";
  if (exhausted) activeID = "";
  if (task.active_llm_profile_id) activeID = String(task.active_llm_profile_id);
  const activeProfile = profiles.find((profile) => profile.id === activeID);
  const currentLabel = exhausted
    ? t("Configuration chain exhausted")
    : task.llm_rotate
      ? t("Worker rotation ({count})", { count: chain.length })
      : (activeProfile?.name ?? (activeID ? t("Config #{id}", { id: activeID }) : t("Follow default config")));
  const activeIndex = chain.indexOf(activeID);
  const backupCount = activeIndex >= 0 ? Math.max(0, chain.length - activeIndex - 1) : 0;
  const currentTitle = [
    currentLabel,
    activeProfile?.model,
    backupCount > 0 ? t("{count} backups", { count: backupCount }) : "",
  ]
    .filter(Boolean)
    .join(" · ");
  let editorDescription = t(
    "Rotation changes apply to new worker intents. Profile changes apply to subsequent LLM calls; in-flight calls keep their provider. Saving resets exhausted profiles.",
  );
  if (terminal) editorDescription = t("The task has ended; changes only affect subsequent main agent conversations.");
  let saveLabel = t("Save");
  if (exhausted) saveLabel = t("Save and reset");
  if (saving) saveLabel = t("Saving");

  const syncDraft = React.useCallback(() => {
    const next = taskProfileIDs(task);
    setLLMRotate(task.llm_rotate ?? false);
    setProfileIDs(next);
    setActiveProfileID(task.active_llm_profile_id ? String(task.active_llm_profile_id) : (next[0] ?? ""));
  }, [task]);

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    if (next) syncDraft();
  };

  const handleProfileIDsChange = (next: string[]) => {
    setProfileIDs(next);
    setActiveProfileID((current) => (next.includes(current) ? current : (next[0] ?? "")));
  };

  const save = async () => {
    setSaving(true);
    try {
      const result = await api.updateTaskLLMProfiles(
        task.id,
        profileIDs.map(Number),
        activeProfileID ? Number(activeProfileID) : undefined,
        llmRotate,
      );
      if (result.switch_event) {
        toast.info(result.switch_event.summary, { id: `task-${task.id}-llm-${result.switch_event.seq}` });
      } else {
        toast.success(
          result.reopened_intents > 0
            ? t("LLM configs updated and {count} quota-blocked intents reopened", { count: result.reopened_intents })
            : t("LLM configs updated"),
        );
      }
      setOpen(false);
      onUpdated();
    } catch (error) {
      toast.error(t("Update failed: {error}", { error: (error as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant={exhausted ? "destructive" : "outline"}
          aria-label={t("View or switch the task LLM config")}
          title={currentTitle}
        >
          <BrainIcon data-icon="inline-start" />
          <span className="hidden max-w-36 truncate lg:inline">{currentLabel}</span>
          {!task.llm_rotate && backupCount > 0 && (
            <span className="hidden text-muted-foreground xl:inline">+{backupCount}</span>
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent ref={popoverContentRef} align="start" className="w-[min(28rem,calc(100vw-2rem))] gap-4 p-4">
        <PopoverHeader>
          <PopoverTitle>
            {task.llm_rotate ? t("Task LLM config chain · Worker rotation on") : t("Task LLM config chain")}
          </PopoverTitle>
          <PopoverDescription>{editorDescription}</PopoverDescription>
        </PopoverHeader>

        {exhausted && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>{t("Configuration chain quota exhausted")}</AlertTitle>
            <AlertDescription>
              {task.llm_failover_reason ??
                t("All selected configs were judged to be out of quota. Saving the chain resets the failure state.")}
            </AlertDescription>
          </Alert>
        )}

        <TaskLLMProfileChain
          profiles={profiles}
          value={profileIDs}
          rotate={llmRotate}
          onRotateChange={setLLMRotate}
          onValueChange={handleProfileIDsChange}
          activeProfileId={activeProfileID}
          onActiveProfileChange={setActiveProfileID}
          inputId="task-llm-profiles"
          disabled={saving}
          portalContainer={popoverContentRef}
        />

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setOpen(false)}>
            {t("Close")}
          </Button>
          <Button type="button" size="sm" onClick={save} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            {saveLabel}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function TaskDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [task, setTask] = React.useState<Task | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = useQueryState(
    "tab",
    "sessions",
    TABS.map((tab) => tab.value),
  );
  const [interceptPendingCount, setInterceptPendingCount] = React.useState(0);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [archiving, setArchiving] = React.useState(false);
  const [resumingPlanning, setResumingPlanning] = React.useState(false);
  const [retrying, setRetrying] = React.useState(false);
  const operatorRequests = unreadNotificationsForTask(useOperatorNotifications(), id);

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, []);

  React.useEffect(() => {
    let alive = true;
    const load = () =>
      api
        .interceptTask(id)
        .then((rows) => {
          if (alive) setInterceptPendingCount(rows.filter((r) => r.status === "pending").length);
        })
        .catch(() => {
          // Polling is best-effort; the next interval retries automatically.
        });
    void load();
    const stopPolling = setVisibleInterval(load, 2000);
    return () => {
      alive = false;
      stopPolling();
    };
  }, [id]);

  const taskLoadInFlight = React.useRef<string | null>(null);
  const load = React.useCallback(() => {
    if (taskLoadInFlight.current === id) return;
    taskLoadInFlight.current = id;
    Promise.all([api.task(id), api.stats(id).catch(() => null)])
      .then(([task, s]) => {
        if (taskLoadInFlight.current !== id) return;
        const base = { ...task };
        const at = s?.active_task;
        if (at) {
          base.in_flight = at.in_flight;
          base.goals_total = at.goals_total;
          base.goals_met = at.goals_met;
          base.engine_mode = s?.engine_mode ?? at.engine_mode;
          base.paused = at.paused;
        }
        setTask(base);
        setPaused(at?.paused ?? base.paused ?? false);
      })
      .catch(() => {
        // Keep the last rendered task state during a transient poll failure.
      })
      .finally(() => {
        if (taskLoadInFlight.current === id) {
          taskLoadInFlight.current = null;
          setLoaded(true);
        }
      });
  }, [id]);
  React.useEffect(() => {
    load();
    const stopPolling = setVisibleInterval(load, 2000);
    return stopPolling;
  }, [load]);

  async function togglePause() {
    if (task && ["done", "failed", "timeout"].includes(task.status)) return;
    const next = !paused;
    try {
      await api.controlTask(id, next ? "pause" : "resume");
      setPaused(next);
      toast.success(next ? t("Exploration paused") : t("Exploration resumed"));
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  // resume_planning clears the planner recovery state of a running task; the
  // server turns it into the full resume for a paused one.
  async function resumePlanning() {
    setResumingPlanning(true);
    try {
      await api.controlTask(id, "resume_planning");
      setPaused(false);
      toast.success(t("Exploration resumed"));
      load();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    } finally {
      setResumingPlanning(false);
    }
  }

  async function retryTask() {
    if (!task || !["failed", "timeout"].includes(task.status)) return;
    setRetrying(true);
    try {
      const result = await api.controlTask(id, "retry");
      toast.success(result.queued ? t("Task #{id} retried, queued", { id }) : t("Task #{id} retried", { id }));
      load();
    } catch (e) {
      toast.error(t("Retry failed: {error}", { error: (e as Error).message }));
    } finally {
      setRetrying(false);
    }
  }

  async function extendTaskTimeout(seconds: number) {
    if (!task || ["done", "failed", "timeout"].includes(task.status)) return;
    try {
      await api.extendTask(id, seconds);
      toast.success(t("Task extended by +{minutes}m", { minutes: Math.round(seconds / 60) }));
      load();
    } catch (e) {
      toast.error(t("Extend failed: {error}", { error: (e as Error).message }));
    }
  }

  async function archiveTask() {
    if (!task || archiving) return;
    setArchiving(true);
    try {
      await api.archiveTask(task.id);
      toast.success(t("Task queued for archiving"));
      router.push("/function/tasks");
    } catch (error) {
      toast.error(t("Archive failed: {error}", { error: (error as Error).message }));
      setArchiving(false);
    }
  }

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">
          {loaded ? t("Task {id} was deleted, archived, or does not exist", { id }) : t("Loading…")}
        </p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks" aria-label={t("View tasks")}>
              <ArrowLeftIcon /> {t("Back to task list")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const completed = task.status === "done";
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  const archiveLifecycleEligible = terminal || paused || task.status === "paused";
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued
    ? t("Queued tasks must be paused first")
    : t("Running tasks must be paused first");
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = t(
      "The task is directly inherited by unarchived task #{id}; archive the dependent task first",
      { id: task.archive_blocked_by_task_id },
    );
  }
  // Planner recovery states worth an operator's eye; a terminal task no longer plans.
  const planning =
    !terminal && task.planning && ["stalled", "retrying", "needs_attention"].includes(task.planning.state)
      ? task.planning
      : null;
  const engineMode = paused ? "paused" : (task.engine_mode ?? "idle");
  let controlVariant: "default" | "secondary" | "outline" = "outline";
  let controlIcon = <PauseIcon data-icon="inline-start" />;
  let controlLabel = t("Pause");
  if (terminal) {
    controlVariant = "secondary";
    controlIcon = <CheckIcon data-icon="inline-start" />;
    controlLabel = completed ? t("Completed") : t("Ended");
  } else if (paused) {
    controlVariant = "default";
    controlIcon = <PlayIcon data-icon="inline-start" />;
    controlLabel = t("Resume");
  }
  const archiveTrigger = (
    <Button
      size="icon-sm"
      variant="ghost"
      disabled={!canArchive || archiving}
      aria-label={canArchive ? t("Archive task") : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Top fixed area */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="workspace-pagebar flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/tasks">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <h1
            data-page-title="compact"
            className="min-w-[7rem] flex-1 truncate text-sm font-semibold"
            title={task.name || task.description}
          >
            {task.name || task.description}
          </h1>
          {operatorRequests.length > 0 && (
            <span
              className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-red-600 px-1 font-semibold text-[10px] text-white tabular-nums leading-none"
              title={t("Operator input requested")}
            >
              {operatorRequests.length}
            </span>
          )}
          <code className="hidden rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground sm:inline">
            {task.id}
          </code>
          <Separator orientation="vertical" className="mx-1 hidden h-4 sm:block" />
          <TaskLLMControl task={task} profiles={profiles} onUpdated={load} />
          <StatusBadge domain={terminal ? "task" : "engine"} value={terminal ? task.status : engineMode} dot />
          {planning && (
            <>
              <Tooltip>
                <TooltipTrigger asChild>
                  <span className="inline-flex">
                    <StatusBadge domain="planning" value={planning.state} dot />
                  </span>
                </TooltipTrigger>
                <TooltipContent className="max-w-sm break-words">{planning.reason}</TooltipContent>
              </Tooltip>
              {/* A paused task has the normal resume in the control button. */}
              {!paused && (
                <Button size="sm" variant="outline" onClick={() => void resumePlanning()} disabled={resumingPlanning}>
                  {resumingPlanning ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
                  {t("Resume planning")}
                </Button>
              )}
            </>
          )}
          {canArchive ? (
            <AlertDialog>
              <AlertDialogTrigger asChild>{archiveTrigger}</AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>{t("Archive task #{id}?", { id: task.id })}</AlertDialogTitle>
                  <AlertDialogDescription>
                    {t(
                      'The task graph, related records, exclusive assets and traffic, working files, and LLM history will be compressed into cold storage. Once archiving completes, restore it from the "Archived" tab of the task list.',
                    )}
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                  <AlertDialogAction onClick={() => void archiveTask()}>{t("Confirm archive")}</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="inline-flex">{archiveTrigger}</span>
              </TooltipTrigger>
              <TooltipContent>{archiveDisabledReason}</TooltipContent>
            </Tooltip>
          )}
          {(task.status === "failed" || task.status === "timeout") && (
            <Button size="sm" variant="outline" onClick={() => void retryTask()} disabled={retrying}>
              {retrying ? <Spinner data-icon="inline-start" /> : <RotateCcwIcon data-icon="inline-start" />}
              {t("Retry")}
            </Button>
          )}
          <Button
            size="sm"
            variant="outline"
            onClick={() => void extendTaskTimeout(900)}
            disabled={terminal}
            title={t("Extend task timeout by 15 minutes")}
          >
            {t("+15m")}
          </Button>
          <Button size="sm" variant={controlVariant} onClick={togglePause} disabled={terminal}>
            {controlIcon}
            {controlLabel}
          </Button>
          <NotificationMenu />
        </div>
        <p className="truncate text-xs text-muted-foreground">{task.goal}</p>
        {/* Tabs */}
        <div className="workspace-tab-rail min-w-0 overflow-x-auto">
          <TabsList aria-label={t("Tasks")} variant="line" className="min-w-max">
            {TABS.map((tabItem) => (
              <TabsTrigger key={tabItem.value} value={tabItem.value}>
                {tabItem.label}
                {tabItem.value === "sessions" && operatorRequests.length > 0 && (
                  <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-red-600 px-1 text-[10px] font-semibold leading-none text-white">
                    {operatorRequests.length > 99 ? "99+" : operatorRequests.length}
                  </span>
                )}
                {tabItem.value === "intercept" && interceptPendingCount > 0 && (
                  <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-amber-500 px-1 text-[10px] font-semibold leading-none text-white">
                    {interceptPendingCount > 99 ? "99+" : interceptPendingCount}
                  </span>
                )}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        <TabsContent data-evidence-panel="" value="sessions" className="mt-0">
          <SessionsTab taskId={id} taskPaused={task?.status === "paused"} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="overview" className="mt-0">
          <OverviewTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="scope" className="mt-0">
          <ScopeTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="activity" className="mt-0">
          <ActivityTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="llm" className="mt-0">
          <LlmTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="graph" className="mt-0">
          <GraphTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="broadcast" className="mt-0">
          <BroadcastTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="findings" className="mt-0">
          <FindingsTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="retests" className="mt-0">
          <RetestsTab key={id} taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="offense" className="mt-0">
          <OffensiveTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="assets" className="mt-0">
          <AssetsTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="credentials" className="mt-0">
          <CredentialsTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="coverage" className="mt-0">
          <CoverageGraphTab taskId={id} coverageEnabled={task?.coverage_enabled !== false} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="dualgraph" className="mt-0">
          <DualGraphTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="repeater" className="mt-0">
          <RepeaterTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="memory" className="mt-0">
          <MemoryTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="intercept" className="mt-0">
          <InterceptTab taskId={id} />
        </TabsContent>
        <TabsContent data-evidence-panel="" value="report" className="mt-0">
          <ReportTab taskId={id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
