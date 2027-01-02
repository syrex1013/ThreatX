"use client";

import { MemoryInspector } from "@/components/memory-inspector";

export function MemoryTab({ taskId }: { taskId: string }) {
  return <MemoryInspector taskId={taskId} />;
}
