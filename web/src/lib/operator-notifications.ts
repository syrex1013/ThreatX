import { useSyncExternalStore } from "react";

import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type { OperatorNotification } from "@/lib/types";

let items: OperatorNotification[] = [];
let started = false;
const listeners = new Set<() => void>();

function emit() {
  for (const listener of listeners) listener();
}

async function load() {
  if (MOCK) return;
  try {
    const next = await api.notifications();
    items = next;
    emit();
  } catch {
    /* keep the last good snapshot */
  }
}

function start() {
  if (started || typeof window === "undefined") return;
  started = true;
  void load();
  window.setInterval(() => {
    if (!document.hidden) void load();
  }, 5000);
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  start();
  return () => {
    listeners.delete(listener);
  };
}

export function useOperatorNotifications(): OperatorNotification[] {
  return useSyncExternalStore(
    subscribe,
    () => items,
    () => [],
  );
}

export { notificationIntentIds, notificationsForTask } from "./operator-notification-filters";
