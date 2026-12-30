import { expect, test } from "@playwright/test";

test("setup redirects when not initialized", async ({ page }) => {
  await page.route("**/api/auth/status", (route) =>
    route.fulfill({ json: { initialized: false } }),
  );
  await page.goto("/login");
  await expect(page).toHaveURL(/setup/, { timeout: 15_000 });
});