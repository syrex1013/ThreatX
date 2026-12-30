import { expect, test } from "@playwright/test";

import { loginAsOperator, stubApi } from "./stub";

test("login succeeds with stub password", async ({ page }) => {
  await stubApi(page);
  await loginAsOperator(page);
  await expect(page).not.toHaveURL(/login/);
});