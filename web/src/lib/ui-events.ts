import { useSyncExternalStore } from "react";

import { openSSE } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import { setVisibleInterval } from "@/lib/polling";

type Topic =
  | "tasks"
  | "findings"
  | "engagements"
  | "assets"
  | "reports"
  | "conversations"
  | "notifications"
  | "approvals";
const subscriptions = new Set<(topics?: readonly Topic[]) => void>();
let live = false;
const connectionListeners = new Set<() => void>();

function subscribeConnection(listener: () => void) {
  connectionListeners.add(listener);
  return () => {
    connectionListeners.delete(listener);
  };
}

export function useUIEventsLive() {
  return useSyncExternalStore(
    subscribeConnection,
    () => live,
    () => false,
  );
}

export function startUIEvents(setLive: (value: boolean) => void) {
  if (MOCK) return;
  const stream = openSSE("/api/ui/events");
  let watchdog: ReturnType<typeof setTimeout>;
  const update = (value: boolean) => {
    if (live === value) return;
    live = value;
    setLive(value);
    for (const listener of connectionListeners) listener();
  };
  const received = () => {
    clearTimeout(watchdog);
    update(true);
    watchdog = setTimeout(() => update(false), 35000);
  };
  stream.addEventListener("resync", () => {
    received();
    for (const refresh of subscriptions) refresh();
  });
  stream.addEventListener("heartbeat", () => {
    if (!live) for (const refresh of subscriptions) refresh();
    received();
  });
  stream.addEventListener("invalidate", (event) => {
    received();
    const { topics } = JSON.parse((event as MessageEvent<string>).data) as { topics: Topic[] };
    for (const refresh of subscriptions) refresh(topics);
  });
  stream.onerror = () => {
    clearTimeout(watchdog);
    update(false);
  };
  return () => {
    clearTimeout(watchdog);
    update(false);
    stream.close();
  };
}

export function refreshOnUIEvents(
  topics: readonly Topic[],
  load: () => unknown | Promise<unknown>,
  fallback: number,
  pollWhileLive = false,
) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let running = false;
  let pending = false;
  let stopped = false;
  const refresh = (changed?: readonly Topic[]) => {
    if (stopped || (changed && !changed.some((topic) => topics.includes(topic)))) return;
    pending = true;
    if (timer !== undefined || running || document.hidden) return;
    timer = setTimeout(async () => {
      timer = undefined;
      if (stopped || document.hidden) return;
      running = true;
      pending = false;
      try {
        await load();
      } catch {
        // Loaders can surface a failure and retry on the next refresh.
      } finally {
        running = false;
        if (pending) refresh();
      }
    }, 200);
  };
  const onVisibility = () => {
    if (!document.hidden) refresh();
  };
  subscriptions.add(refresh);
  document.addEventListener("visibilitychange", onVisibility);
  const stopPolling = setVisibleInterval(() => {
    if (!live || pollWhileLive) refresh();
  }, fallback);
  return () => {
    stopped = true;
    clearTimeout(timer);
    subscriptions.delete(refresh);
    document.removeEventListener("visibilitychange", onVisibility);
    stopPolling();
  };
}
