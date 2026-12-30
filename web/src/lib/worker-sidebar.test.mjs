import { exhaustedStartsCollapsed, groupWorkerSessions, workerBucket, workerMatchesFilter } from "./worker-sidebar.ts";
import assert from "node:assert/strict";
import test from "node:test";

const session = (id, status) => ({
  id,
  role: "worker",
  title: id,
  status,
  live: status === "running",
  last_activity: "",
});

test("workerBucket maps session status onto sidebar sections", () => {
  assert.equal(workerBucket("running"), "active");
  assert.equal(workerBucket("paused"), "active");
  assert.equal(workerBucket("pending"), "queued");
  assert.equal(workerBucket("done"), "completed");
  assert.equal(workerBucket("exhausted"), "exhausted");
  assert.equal(workerBucket("stopped"), "exhausted");
  assert.equal(workerBucket("blocked"), "exhausted");
});

test("groupWorkerSessions applies the All | Active | Done | Exhausted filter", () => {
  const rows = [
    session("1", "running"),
    session("2", "pending"),
    session("3", "done"),
    session("4", "exhausted"),
    session("5", "stopped"),
  ];
  const all = groupWorkerSessions(rows, "all");
  assert.deepEqual(
    all.active.map((s) => s.id),
    ["1"],
  );
  assert.deepEqual(
    all.queued.map((s) => s.id),
    ["2"],
  );
  assert.equal(groupWorkerSessions(rows, "active").exhausted.length, 0);
  assert.equal(groupWorkerSessions(rows, "done").completed.length, 1);
  assert.equal(groupWorkerSessions(rows, "exhausted").exhausted.length, 2);
  assert.equal(workerMatchesFilter("pending", "active"), true);
});

test("exhausted section starts collapsed only when more than five rows", () => {
  assert.equal(exhaustedStartsCollapsed(5), false);
  assert.equal(exhaustedStartsCollapsed(6), true);
});
