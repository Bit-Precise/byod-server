import { test, expect } from "@playwright/test";

test("audit UI renders page URLs, routes, redirect and departure reasons", async ({ page }) => {
  await page.route("**/auth/me", r => r.fulfill({ json: { user: { id: "admin", platform_admin: true, enabled: true }, capabilities: { platform_admin: true, exam_admin: true }, csrf_token: "test" } }));
  const events = [
    { id: "one", session_id: "session", type: "page_redirect", severity: "info", occurred_at: 1791354000, audit: { type: "page_redirect", client_event_id: "id1", observed_at_ms: 1791354000000, url: "https://cs101.gbu.edu.cn/paper", redirect_url: "https://iaaa.gbu.edu.cn/login", route: "tunnel", route_reason: "network", outcome: "redirect", http_status: 302 } },
    { id: "two", session_id: "session", type: "exam_left", severity: "info", occurred_at: 1791354100, audit: { type: "exam_left", client_event_id: "id2", observed_at_ms: 1791354100000, reason: "tab_closed" } },
  ];
  await page.route("**/admin/api/**", r => r.fulfill({ json: new URL(r.request().url()).pathname === "/admin/api/events" ? events : [], headers: { "X-Total-Count": "0" } }));
  await page.goto("/admin/audit");
  await expect(page.getByText("页面重定向", { exact: true })).toBeVisible();
  await expect(page.getByText("https://cs101.gbu.edu.cn/paper", { exact: true })).toBeVisible();
  await expect(page.getByText("→ https://iaaa.gbu.edu.cn/login", { exact: true })).toBeVisible();
  await expect(page.getByText("Tunnel · 网络请求 · 重定向 · HTTP 302", { exact: true })).toBeVisible();
  await expect(page.getByText("关闭考试标签页", { exact: true })).toBeVisible();
  await expect(page.getByText(/浏览器记录：/)).toHaveCount(2);
});
