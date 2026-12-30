import assert from "node:assert/strict";
import test from "node:test";

import {
  applyPanelDrop,
  DEFAULT_DASHBOARD_PLACEMENTS as defaults,
  mergeDashboardLayout,
  movePanel,
  parseDashboardLayoutJson,
  placementsForTab,
} from "./dashboard-layout-model.ts";

const ids = (panels) => panels.map(({ id }) => id);

test("saved layout drops invalid and duplicate panels without losing defaults", () => {
  const panels = mergeDashboardLayout({
    panels: [
      null,
      { id: "unknown", column: "left" },
      { id: "timeline", column: "left" },
      { id: "timeline", column: "right" },
      { id: "tasks", column: "invalid" },
    ],
  });
  assert.deepEqual(ids(panels), ["timeline", "tasks", "operational-metrics", "findings", "diagnostics", "model-usage"]);
  assert.equal(panels[0].column, "left");
  assert.equal(panels[1].column, "left");
  for (const raw of [null, "{broken", "[]", '{"panels":null}']) {
    assert.deepEqual(parseDashboardLayoutJson(raw), defaults);
  }
});

test("up/down moves change visible order, skip hidden tabs, and stop at boundaries", () => {
  const moved = movePanel(defaults, "findings", "up", "overview");
  assert.deepEqual(ids(moved).slice(0, 4), ["operational-metrics", "findings", "tasks", "timeline"]);
  assert.deepEqual(movePanel(moved, "findings", "down", "overview"), defaults);
  assert.deepEqual(movePanel(defaults, "tasks", "up", "operations"), defaults);
  assert.deepEqual(movePanel(defaults, "model-usage", "down", "costs"), defaults);
});

test("column moves preserve order and leave input unchanged", () => {
  const left = movePanel(defaults, "timeline", "left", "overview");
  const full = movePanel(left, "timeline", "full", "overview");
  assert.equal(left.find(({ id }) => id === "timeline").column, "left");
  assert.equal(full.find(({ id }) => id === "timeline").column, "full");
  assert.deepEqual(ids(full), ids(defaults));
  assert.equal(defaults.find(({ id }) => id === "timeline").column, "right");
});

test("dropping down or up changes position and adopts target column", () => {
  const down = applyPanelDrop(defaults, "tasks", "timeline");
  assert.deepEqual(ids(down).slice(0, 4), ["operational-metrics", "findings", "timeline", "tasks"]);
  assert.equal(down.find(({ id }) => id === "tasks").column, "right");
  const up = applyPanelDrop(defaults, "timeline", "tasks");
  assert.deepEqual(ids(up).slice(0, 4), ["operational-metrics", "timeline", "tasks", "findings"]);
  assert.equal(up.find(({ id }) => id === "timeline").column, "left");
  assert.deepEqual(ids(placementsForTab(down, "operations")), ["findings", "timeline", "tasks", "diagnostics"]);
});
