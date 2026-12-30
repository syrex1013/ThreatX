import type { OperatorNotification } from "./types";

export function notificationsForTask(items: OperatorNotification[], taskId: string): OperatorNotification[] {
  return items.filter((item) => item.task_id === taskId);
}

export function notificationIntentIds(items: OperatorNotification[], taskId: string): Set<string> {
  return new Set(notificationsForTask(items, taskId).map((item) => item.intent_id));
}
