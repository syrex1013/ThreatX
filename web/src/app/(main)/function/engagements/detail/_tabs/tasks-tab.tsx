"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { PlusIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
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
import type { Engagement, Task } from "@/lib/types";

export function TasksTab({
  memberTasks,
  candidateTasks,
  engagementsByID,
  onRemoveTask,
  onMoveSelectedTasks,
  assigning,
}: {
  engagement: Engagement;
  memberTasks: Task[];
  candidateTasks: Task[];
  engagementsByID: Map<number, Engagement>;
  onRemoveTask: (taskId: string) => Promise<void>;
  onMoveSelectedTasks: (taskIds: string[]) => Promise<void>;
  assigning: boolean;
}) {
  const router = useRouter();
  const [addTasksOpen, setAddTasksOpen] = React.useState(false);
  const [selectedTaskIDs, setSelectedTaskIDs] = React.useState<string[]>([]);

  return (
    <>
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
            <div className="flex flex-col items-start gap-3">
              <p className="text-muted-foreground text-sm">{t("No tasks in this engagement")}</p>
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  setSelectedTaskIDs([]);
                  setAddTasksOpen(true);
                }}
              >
                <PlusIcon data-icon="inline-start" />
                {t("Add tasks")}
              </Button>
            </div>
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
                <Button size="sm" variant="ghost" onClick={() => void onRemoveTask(task.id)}>
                  {t("Remove")}
                </Button>
              </div>
            ))
          )}
        </CardContent>
      </Card>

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
            <Button
              disabled={assigning || selectedTaskIDs.length === 0}
              onClick={() =>
                void onMoveSelectedTasks(selectedTaskIDs).then(() => {
                  setAddTasksOpen(false);
                  setSelectedTaskIDs([]);
                })
              }
            >
              {t("Move selected tasks")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
