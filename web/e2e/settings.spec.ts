import { expect, test } from "@playwright/test";

import { loginAsOperator, stubApi } from "./stub";

test.beforeEach(async ({ page }) => {
  await stubApi(page);
  await loginAsOperator(page);
});

test("findings triage section shows controls", async ({ page }) => {
  await page.goto("/system/settings?section=findings");
  await expect(page.getByLabel(/triage model profile/i)).toBeVisible();
  await expect(page.getByLabel(/minimum confidence/i)).toBeVisible();
});

test("interface preferences persist without horizontal overflow", async ({ page }) => {
  await page.goto("/system/settings?section=interface");
  if ((page.viewportSize()?.width ?? 1280) < 1024) {
    const sections = page.getByRole("combobox", { name: "Settings sections", exact: true });
    await expect(sections).toHaveValue("interface");
    await sections.selectOption("about");
    await expect(page).toHaveURL(/[?&]section=about/);
    await sections.selectOption("interface");
  }
  await page.getByLabel("Table density", { exact: true }).click();
  await page.getByRole("option", { name: "Compact", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-table-density", "compact");
  await page.getByLabel("Home route after login", { exact: true }).click();
  await page.getByRole("option", { name: "Tasks", exact: true }).click();
  await page.reload();
  await expect(page.getByLabel("Table density", { exact: true })).toContainText("Compact");
  await expect(page.getByLabel("Home route after login", { exact: true })).toContainText("Tasks");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
});

test("theme presets change both palettes and persist with the selected mode", async ({ page }) => {
  await page.goto("/system/settings?section=interface");
  const presets = [
    ["threatsoft", "ThreatSoft"],
    ["brutalist", "Brutalist"],
    ["neon", "Neon"],
    ["soft-pop", "Soft Pop"],
    ["tangerine", "Tangerine"],
    ["threatvector", "Threat Vector"],
  ] as const;
  const palettes: string[][] = [];
  for (const mode of ["light", "dark"]) {
    if (mode === "dark") {
      await page.getByRole("button", { name: /^Current theme:/ }).click();
    }
    await expect(page.locator("html")).toHaveAttribute("data-theme-mode", mode);
    const colors: string[] = [];
    for (const [value, label] of presets) {
      await page.getByLabel("Theme preset", { exact: true }).click();
      await page.getByRole("option", { name: label, exact: true }).click();
      await expect(page.locator("html")).toHaveAttribute("data-theme-preset", value);
      colors.push(
        await page.evaluate(() => {
          const style = getComputedStyle(document.documentElement);
          return ["--primary", "--background", "--foreground"]
            .map((key) => style.getPropertyValue(key).trim())
            .join("|");
        }),
      );
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
    }
    expect(new Set(colors).size).toBe(presets.length);
    palettes.push(colors);
  }
  for (let index = 0; index < presets.length; index++) {
    expect(palettes[0][index]).not.toBe(palettes[1][index]);
  }
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme-preset", "threatvector");
  await expect(page.locator("html")).toHaveAttribute("data-theme-mode", "dark");
  await expect(page.getByLabel("Theme preset", { exact: true })).toContainText("Threat Vector");
});

test("unknown saved theme falls back to ThreatSoft", async ({ page, baseURL }) => {
  await page.context().addCookies([{ name: "theme_preset", value: "unknown-preset", url: baseURL! }]);
  await page.goto("/system/settings?section=interface");
  await expect(page.locator("html")).toHaveAttribute("data-theme-preset", "threatsoft");
  await expect(page.getByLabel("Theme preset", { exact: true })).toContainText("ThreatSoft");
});
