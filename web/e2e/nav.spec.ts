import { expect, test } from "@playwright/test";

import { loginAsOperator, stubApi } from "./stub";

test.beforeEach(async ({ page }) => {
  await stubApi(page);
  await loginAsOperator(page);
});

test("sidebar reaches system settings", async ({ page }) => {
  await page.goto("/system/settings?section=traffic");
  await expect(page.getByRole("heading", { name: /system settings/i })).toBeVisible();
});

test("detailed dashboard retains previous panels and query tabs", async ({ page }) => {
  await page.route("**/api/tasks", (route) =>
    route.fulfill({
      json: {
        tasks: [
          {
            id: "42",
            name: "Detailed display fixture",
            description: "Existing task details remain available.",
            status: "paused",
            engine_mode: "exploring",
            created_at: "2026-12-30T00:00:00Z",
            created_unix: 1798588800,
            goals_met: 2,
            goals_total: 4,
          },
        ],
        active: "",
      },
    }),
  );
  await page.route("**/api/llm/profiles", (route) =>
    route.fulfill({
      json: { profiles: [{ id: "7", name: "UI fixture", model: "fixture-model", is_default: true }] },
    }),
  );
  await page.goto("/dashboard");
  await expect(page.getByRole("heading", { name: "Operations overview", exact: true })).toBeVisible();
  expect(await page.evaluate(() => getComputedStyle(document.body).fontFamily)).toMatch(/geist/i);
  await expect(page.getByRole("region", { name: "Operational work", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Model usage and cache", exact: true })).toBeVisible();
  await expect(page.getByText("System status", { exact: true })).toBeVisible();
  await expect(page.getByText("Asset distribution", { exact: true })).toBeVisible();
  await expect(page.getByText("fixture-model", { exact: true })).toBeVisible();
  await expect(page.getByText("#42", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /Detailed display fixture/ }).click();
  await expect(page.getByText("Existing task details remain available.", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: /Open task/ })).toHaveAttribute("href", "/function/tasks/detail?id=42");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
  await page.getByRole("tab", { name: "Operations", exact: true }).click();
  await expect(page).toHaveURL(/[?&]tab=operations/);
  await expect(page.getByRole("region", { name: "Operational work", exact: true })).toBeVisible();
  await page.getByRole("tab", { name: "LLM token usage", exact: true }).click();
  await expect(page).toHaveURL(/[?&]tab=costs/);
  await page.reload();
  await expect(page.getByRole("tab", { name: "LLM token usage", exact: true })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(page.getByRole("region", { name: "Model usage and cache", exact: true })).toBeVisible();
});
