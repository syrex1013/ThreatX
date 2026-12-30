import type { Session, SessionStatus } from "./types";

export type WorkerBucket = "active" | "queued" | "completed" | "exhausted";
export type WorkerFilter = "all" | "active" | "done" | "exhausted";

export const WORKER_BUCKETS: WorkerBucket[] = ["active", "queued", "completed", "exhausted"];

export function workerBucket(status: SessionStatus | undefined): WorkerBucket {
  switch (status) {
    case "running":
    case "paused":
      return "active";
    case "pending":
      return "queued";
    case "done":
      return "completed";
    default:
      return "exhausted";
  }
}

export function workerMatchesFilter(status: SessionStatus | undefined, filter: WorkerFilter): boolean {
  if (filter === "all") return true;
  const bucket = workerBucket(status);
  if (filter === "active") return bucket === "active" || bucket === "queued";
  if (filter === "done") return bucket === "completed";
  return bucket === "exhausted";
}

export function groupWorkerSessions(sessions: Session[], filter: WorkerFilter): Record<WorkerBucket, Session[]> {
  const groups: Record<WorkerBucket, Session[]> = { active: [], queued: [], completed: [], exhausted: [] };
  for (const session of sessions) {
    if (session.role !== "worker") continue;
    if (!workerMatchesFilter(session.status, filter)) continue;
    groups[workerBucket(session.status)].push(session);
  }
  return groups;
}

export function exhaustedStartsCollapsed(count: number): boolean {
  return count > 5;
}
