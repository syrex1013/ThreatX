import { expect, test } from "@playwright/test";
import { loginAsOperator, stubApi } from "./stub";

const panel = (id: string) => `[data-dashboard-panel="${id}"]`;
const action = (name: string) => `[data-dashboard-action="${name}"]`;

test.beforeEach(async ({ page }) => {
  await stubApi(page);
  await loginAsOperator(page);
  await page.goto("/dashboard");
});

test("panel controls reorder, move columns, persist across tabs, and reset", async ({ page }) => {
  await expect(page.locator("[data-dashboard-panel]")).toHaveCount(6);
  await page.locator(action("toggle-customize")).click();
  await page.locator(`${panel("operational-metrics")} ${action("move-down")}`).click();
  await expect
    .poll(() =>
      page
        .locator(panel("operational-metrics"))
        .evaluate(
          (element) =>
            element.getBoundingClientRect().bottom <=
            document.querySelector('[data-dashboard-panel="findings"]')!.getBoundingClientRect().top,
        ),
    )
    .toBe(true);
  await page.locator(action("reset-layout")).click();
  await page.locator(`${panel("findings")} ${action("move-up")}`).focus();
  await page.keyboard.press("Enter");
  const order = () =>
    page
      .locator("[data-dashboard-panel]")
      .evaluateAll((nodes) => nodes.map((node) => node.getAttribute("data-dashboard-panel")));
  await expect
    .poll(order)
    .toEqual(["operational-metrics", "findings", "tasks", "timeline", "diagnostics", "model-usage"]);
  await page.locator(`${panel("timeline")} ${action("move-full")}`).click();
  await expect(page.locator(panel("timeline"))).toHaveAttribute("data-column", "full");
  await page.locator(`${panel("timeline")} ${action("move-left")}`).click();
  await expect(page.locator(panel("timeline"))).toHaveAttribute("data-column", "left");
  await expect(page.locator(`${panel("timeline")} ${action("move-left")}`)).toBeFocused();
  await page.reload();
  await expect(page.locator(panel("timeline"))).toHaveAttribute("data-column", "left");
  await expect(page.locator(action("drag-handle"))).toHaveCount(0);
  await page.getByRole("tab", { name: "Operations", exact: true }).click();
  await expect.poll(order).toEqual(["findings", "tasks", "timeline", "diagnostics"]);
  await expect(page.locator(panel("timeline"))).toHaveAttribute("data-column", "left");
  await page.locator(action("toggle-customize")).click();
  await page.locator(action("reset-layout")).click();
  await expect.poll(order).toEqual(["tasks", "findings", "timeline", "diagnostics"]);
  await expect(page.locator(panel("timeline"))).toHaveAttribute("data-column", "right");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
});

test("pointer dragging moves columns and reorders panels", async ({ page }, testInfo) => {
  test.skip(testInfo.project.name === "mobile", "Mobile uses the same accessible movement controls.");
  await page.locator(action("toggle-customize")).click();
  const drag = async (target: string) => {
    const source = await page.locator(`${panel("tasks")} ${action("drag-handle")}`).boundingBox();
    const destination = await page.locator(target).boundingBox();
    if (!source || !destination) throw new Error("Visible drag source and target required");
    await page.mouse.move(source.x + source.width / 2, source.y + source.height / 2);
    await page.mouse.down();
    await page.mouse.move(source.x + source.width / 2 + 10, source.y + source.height / 2, { steps: 4 });
    await page.mouse.move(destination.x + destination.width / 2, destination.y + destination.height / 2, { steps: 20 });
    await page.mouse.up();
  };
  await drag('[data-column-drop="right"]');
  await expect(page.locator(panel("tasks"))).toHaveAttribute("data-column", "right");
  await drag(`${panel("findings")} ${action("drag-handle")}`);
  await expect(page.locator(panel("tasks"))).toHaveAttribute("data-column", "left");
  await expect
    .poll(() =>
      page.evaluate(() => {
        const saved = JSON.parse(localStorage.getItem("threatx_dashboard_panel_layout")!);
        const ids = saved.panels.map((item: { id: string }) => item.id);
        return ids.indexOf("tasks") > ids.indexOf("findings");
      }),
    )
    .toBe(true);
  await page.reload();
  await expect(page.locator(panel("tasks"))).toHaveAttribute("data-column", "left");
});

test("invalid saved panels cannot hide or duplicate dashboard content", async ({ page }) => {
  await page.evaluate(() =>
    localStorage.setItem(
      "threatx_dashboard_panel_layout",
      JSON.stringify({
        panels: [
          { id: "timeline", column: "left" },
          { id: "timeline", column: "right" },
          { id: "unknown", column: "full" },
          null,
        ],
      }),
    ),
  );
  await page.reload();
  await expect(page.locator("[data-dashboard-panel]")).toHaveCount(6);
  await expect(page.locator(panel("timeline"))).toHaveAttribute("data-column", "left");
  await expect(page.getByRole("region", { name: "Operational metrics", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Model usage and cache", exact: true })).toBeVisible();
});
