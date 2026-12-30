import type { OperatorNotification } from "./types";

export function unreadOperatorNotifications(items: OperatorNotification[]): OperatorNotification[] {
  return items.filter((item) => !item.read);
}

export function operatorNotificationUnreadCount(items: OperatorNotification[]): number {
  return unreadOperatorNotifications(items).length;
}

export function notificationsForTask(items: OperatorNotification[], taskId: string): OperatorNotification[] {
  return items.filter((item) => item.task_id === taskId);
}

export function unreadNotificationsForTask(items: OperatorNotification[], taskId: string): OperatorNotification[] {
  return unreadOperatorNotifications(items).filter((item) => item.task_id === taskId);
}

export function notificationIntentIds(items: OperatorNotification[], taskId: string): Set<string> {
  return new Set(notificationsForTask(items, taskId).map((item) => item.intent_id));
}

export function unreadNotificationIntentIds(items: OperatorNotification[], taskId: string): Set<string> {
  return new Set(unreadNotificationsForTask(items, taskId).map((item) => item.intent_id));
}