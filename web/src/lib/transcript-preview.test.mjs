import { compactDuration, splitPreview, workerTurnTimeBadge } from "./transcript-preview.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("splitPreview keeps short blocks intact and clamps long ones", () => {
  assert.deepEqual(splitPreview("one\ntwo"), { preview: "one\ntwo", truncated: false });
  const long = ["a", "b", "c", "d", "e", "f", "g"].join("\n");
  assert.deepEqual(splitPreview(long), { preview: "a\nb\nc\nd\ne", truncated: true });
});

test("workerTurnTimeBadge renders turns and compact duration", () => {
  const now = Date.parse("2026-12-30T01:21:00Z");
  assert.equal(workerTurnTimeBadge(17, "2026-12-30T01:00:00Z", now), "17t · 21m");
  assert.equal(compactDuration(45_000), "45s");
});
