import type { Page } from "@playwright/test";

export const E2E_PASSWORD = "correct-horse-battery-staple";

function e2eToken() {
  const payload = Buffer.from(
    JSON.stringify({ sub: "administrator", exp: Math.floor(Date.now() / 1000) + 86_400 }),
  ).toString("base64url");
  return `e2e.${payload}.sig`;
}

const settings = {
  traffic_capture: false,
  agent_traffic_binding: false,
  llm_record: false,
  web_search_enabled: false,
  web_search_backend: "ddgs",
  brave_key_set: false,
  tavily_key_set: false,
  keenable_key_set: false,
  triage_profile_id: 0,
  triage_min_confidence: 0.5,
  notify_enabled: true,
};

export async function loginAsOperator(page: Page) {
  await page.goto("/login");
  await page.getByLabel(/password/i).fill(E2E_PASSWORD);
  await page.getByRole("checkbox").check();
  await Promise.all([
    page.waitForURL((url) => !url.pathname.includes("/login")),
    page.getByRole("button", { name: /sign in|log in/i }).click(),
  ]);
}

export async function stubApi(page: Page) {
  await page.route("**/api/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname.replace(/^\/api/, "");
    const method = route.request().method();

    if (path === "/auth/status" && method === "GET") {
      return route.fulfill({ json: { initialized: true } });
    }
    if (path === "/auth/login" && method === "POST") {
      const body = route.request().postDataJSON() as { password?: string };
      if (body?.password !== E2E_PASSWORD) {
        return route.fulfill({ status: 401, json: { error: "unauthorized" } });
      }
      return route.fulfill({ json: { token: e2eToken() } });
    }
    if (path === "/tasks" && method === "GET") {
      return route.fulfill({ json: { tasks: [], active: "" } });
    }
    if (path === "/notifications" && method === "GET") {
      return route.fulfill({ json: { notifications: [] } });
    }
    if (["/companies", "/engagements", "/exploration/findings", "/tokens/conversations"].includes(path) && method === "GET") {
      return route.fulfill({ json: [] });
    }
    if (path === "/stats" && method === "GET") {
      return route.fulfill({ json: {} });
    }
    if (path === "/settings" && method === "GET") {
      return route.fulfill({ json: settings });
    }
    if (path === "/settings" && method === "PUT") {
      const patch = route.request().postDataJSON() as Record<string, unknown>;
      return route.fulfill({ json: { ...settings, ...patch } });
    }
    if (path === "/health" && method === "GET") {
      return route.fulfill({ json: { version: "e2e", build: { commit: "test" }, isolation: { mode: "test" } } });
    }
    if (path === "/llm/profiles" && method === "GET") {
      return route.fulfill({ json: { profiles: [] } });
    }
    return route.fulfill({ json: {} });
  });
}