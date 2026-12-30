import assert from "node:assert/strict";
import test from "node:test";

import { interceptApprovalHref } from "./approval-source-link.ts";

test("interceptApprovalHref prefers chat when conversation_id is set", () => {
  const href = interceptApprovalHref({ id: 42, conversation_id: 7, task_id: "3" });
  assert.equal(href, "/chat?approval=42&c=7");
});

test("interceptApprovalHref uses task sessions when only task_id is set", () => {
  const href = interceptApprovalHref({ id: 9, task_id: "12" });
  assert.equal(href, "/function/tasks/detail?approval=9&id=12&tab=sessions");
});

test("interceptApprovalHref falls back to approvals queue", () => {
  assert.equal(interceptApprovalHref({ id: 1 }), "/system/intercept/approvals");
});