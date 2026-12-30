import { useSyncExternalStore } from "react";

import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import { refreshOnUIEvents } from "@/lib/ui-events";

let count = 0;
let started = false;
const listeners = new Set<() => void>();

function emit() {
  for (const listener of listeners) listener();
}

async function load() {
  if (MOCK) return;
  try {
    const list = await api.interceptPending();
    count = list.length;
    emit();
  } catch {
    /* keep last count */
  }
}

export function refreshInterceptPendingCount(): void {
  void load();
}

function start() {
  if (started || typeof window === "undefined") return;
  started = true;
  void load();
  refreshOnUIEvents(["approvals"], load, 5000);
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  start();
  return () => {
    listeners.delete(listener);
  };
}

export function useInterceptPendingCount(): number {
  return useSyncExternalStore(
    subscribe,
    () => count,
    () => 0,
  );
}