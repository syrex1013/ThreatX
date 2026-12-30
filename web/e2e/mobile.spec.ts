import { expect, test } from "@playwright/test";

import { loginAsOperator, stubApi } from "./stub";

test("tasks page fits mobile viewport", async ({ page }) => {
  await stubApi(page);
  await loginAsOperator(page);
  await page.goto("/function/tasks");
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth <= window.innerWidth + 1,
  );
  expect(overflow).toBe(true);
});