"use client";

import { DualGraphView } from "@/components/dual-graph-view";

export function DualGraphTab({ taskId }: { taskId: string }) {
  return <DualGraphView taskId={taskId} />;
}
