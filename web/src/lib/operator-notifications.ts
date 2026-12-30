import { useSyncExternalStore } from "react";

import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type { OperatorNotification } from "@/lib/types";
import { refreshOnUIEvents } from "@/lib/ui-events";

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
    items = next.map((item) => ({ ...item, read: Boolean(item.read) }));
    emit();
  } catch {
    /* keep the last good snapshot */
  }
}

export function refreshOperatorNotifications(): void {
  void load();
}

function patchRead(ids: Iterable<string>) {
  const want = new Set(ids);
  if (!want.size) return;
  items = items.map((item) => (want.has(item.id) ? { ...item, read: true } : item));
  emit();
}

export async function markOperatorNotificationsRead(ids: string[]): Promise<void> {
  if (!ids.length || MOCK) return;
  patchRead(ids);
  try {
    await api.notificationsMarkRead({ ids });
  } catch {
    void load();
  }
}

export async function markAllOperatorNotificationsRead(): Promise<void> {
  if (MOCK) return;
  const unread = items.filter((item) => !item.read).map((item) => item.id);
  patchRead(unread);
  try {
    await api.notificationsMarkRead({ all: true });
  } catch {
    void load();
  }
}

function start() {
  if (started || typeof window === "undefined") return;
  started = true;
  void load();
  refreshOnUIEvents(["notifications"], load, 5000);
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

export {
  notificationIntentIds,
  notificationsForTask,
  operatorNotificationUnreadCount,
  unreadNotificationIntentIds,
  unreadNotificationsForTask,
  unreadOperatorNotifications,
} from "./operator-notification-filters";