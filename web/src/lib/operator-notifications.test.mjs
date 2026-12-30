import { notificationIntentIds, notificationsForTask } from "./operator-notification-filters.ts";
import assert from "node:assert/strict";
import test from "node:test";

const items = [
  {
    id: "a",
    kind: "operator_input",
    task_id: "3",
    task_name: "xeggex",
    intent_id: "658",
    question: "apk",
    created_at: "",
  },
  {
    id: "b",
    kind: "operator_input",
    task_id: "1",
    task_name: "other",
    intent_id: "10",
    question: "otp",
    created_at: "",
  },
];

test("notificationsForTask keeps only that task", () => {
  assert.deepEqual(
    notificationsForTask(items, "3").map((item) => item.intent_id),
    ["658"],
  );
});

test("notificationIntentIds returns the worker ids waiting on input", () => {
  assert.deepEqual([...notificationIntentIds(items, "3")], ["658"]);
});
