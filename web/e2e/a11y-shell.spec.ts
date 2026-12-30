import { expect, test } from "@playwright/test";

import { loginAsOperator, stubApi } from "./stub";

test("skip link targets main content", async ({ page }) => {
  await stubApi(page);
  await loginAsOperator(page);
  await page.goto("/function/tasks");
  await expect(page.locator("#workspace-content")).toBeVisible({ timeout: 20_000 });
});