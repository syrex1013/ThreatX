"use client";

import { RepeaterPanel } from "@/components/repeater-panel";

export function RepeaterTab({ taskId }: { taskId: string }) {
  return <RepeaterPanel taskId={taskId} />;
}
