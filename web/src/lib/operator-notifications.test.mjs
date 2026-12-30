import assert from "node:assert/strict";
import test from "node:test";

import {
  notificationIntentIds,
  notificationsForTask,
  operatorNotificationUnreadCount,
  unreadNotificationIntentIds,
  unreadNotificationsForTask,
  unreadOperatorNotifications,
} from "./operator-notification-filters.ts";

const items = [
  {
    id: "operator:3:658",
    kind: "operator_input",
    task_id: "3",
    task_name: "Target Alpha",
    intent_id: "658",
    question: "paste links",
    created_at: "2026-12-30T00:00:00Z",
    read: false,
  },
  {
    id: "operator:3:659",
    kind: "operator_input",
    task_id: "3",
    task_name: "Target Alpha",
    intent_id: "659",
    question: "old",
    created_at: "2026-12-30T00:00:01Z",
    read: true,
  },
  {
    id: "operator:9:12",
    kind: "operator_input",
    task_id: "9",
    task_name: "Other",
    intent_id: "12",
    question: "captcha",
    created_at: "2026-12-30T00:00:02Z",
    read: false,
  },
];

test("notificationsForTask keeps only that task", () => {
  assert.equal(notificationsForTask(items, "3").length, 2);
});

test("unreadOperatorNotifications drops read rows", () => {
  assert.equal(unreadOperatorNotifications(items).length, 2);
  assert.equal(operatorNotificationUnreadCount(items), 2);
});

test("unreadNotificationsForTask filters per task", () => {
  assert.equal(unreadNotificationsForTask(items, "3").length, 1);
});

test("notificationIntentIds returns every waiting worker on the task", () => {
  assert.deepEqual([...notificationIntentIds(items, "3")].sort(), ["658", "659"]);
});

test("unreadNotificationIntentIds returns only unread workers", () => {
  assert.deepEqual([...unreadNotificationIntentIds(items, "3")], ["658"]);
});