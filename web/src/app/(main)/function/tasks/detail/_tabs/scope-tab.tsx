"use client";

import { OverviewTab } from "./overview-tab";

export function ScopeTab({ taskId }: { taskId: string }) {
  return <OverviewTab taskId={taskId} mode="scope" />;
}