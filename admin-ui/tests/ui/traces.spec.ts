import { test, expect } from "@playwright/test";

test("trace switches are independent, protected by CSRF and persist on reload", async ({ page }) => {
  let selection = {installer:true,startup:true,login:true,exam_list:true,exam_start:true,xhttp:true,crash:true,exam_complete:true,timeline:true,device:true};
  await page.route("**/auth/me", r => r.fulfill({json:{user:{id:"admin",platform_admin:true},capabilities:{platform_admin:true},csrf_token:"test-csrf"}}));
  await page.route("**/admin/api/**", async route => {
    const r=route.request();
    if (!r.url().endsWith("/trace-settings")) return route.fulfill({json:[]});
    if (r.method()==="PUT") {
      expect(r.headers()["x-csrf-token"]).toBe("test-csrf");
      selection = r.postDataJSON();
    }
    await route.fulfill({json:selection});
  });
  await page.goto("/admin/traces");
  const switches=page.getByRole("switch");
  await expect(switches).toHaveCount(10);
  const tunnel = page.getByRole("switch",{name:"XHTTP 隧道"});
  await tunnel.click();
  await page.getByRole("switch",{name:"设备信息"}).click();
  await page.getByRole("button",{name:"保存设置"}).click();
  await expect(page.getByText("已保存")).toBeVisible();
  expect(selection.device).toBe(false);
  expect(selection.xhttp).toBe(false);
  await page.reload();
  await expect(tunnel).not.toBeChecked();
  await expect(page.getByRole("switch",{name:"开始考试"})).toBeChecked();
  await expect(page.getByRole("button",{name:"保存设置"})).toBeDisabled();
});

test("user directory opens a paged trace and audit timeline, with stable links after refresh", async ({page}) => {
  const account = {id:"sample-user",nickname:"示例学生",enabled:true,subject:"oidc-account",platform_admin:false};
  const trace = "abcdef0198765432".repeat(2);
  const at = "2026-12-19T12:00:00Z";
  await page.route("**/auth/me", r => r.fulfill({json:{user:{id:"admin",platform_admin:true},capabilities:{platform_admin:true},csrf_token:"test-csrf"}}));
  await page.route("**/admin/api/**", r => {
    const url = new URL(r.request().url());
    if (url.pathname.endsWith("/users")) return r.fulfill({json:[account], headers:{"X-Total-Count":"1"}});
    if (url.pathname.endsWith("/users/sample-user")) return r.fulfill({json:account});
    if (url.pathname.endsWith("/users/sample-user/timeline")) {
      const more=url.searchParams.get("page")==="1";
      return r.fulfill({json:{sentry_user:"a".repeat(32),has_more:more,events:more ? [
        {at,operation:"exam_completed",session_id:"demo-session",attempt_id:"b".repeat(32)},
        {at,operation:"exam.complete",result:"completed",duration_ms:155,trace_id:trace,attempt_id:"b".repeat(32),exam_name:"示例考试",exam_id:"demo-exam"},
      ] : [{at,operation:"installer.install",installation_id:"c".repeat(32),result:"completed"}]}});
    }
    return r.fulfill({json:[]});
  });
  await page.goto("/admin/users");
  const search = page.getByRole("searchbox", { name: "搜索用户" });
  await search.fill(account.id);
  const request = page.waitForRequest(req => new URL(req.url()).searchParams.get("q") === account.id);
  await search.press("Enter");
  await request;
  const sentry = page.getByRole("link", {name: "Sentry"});
  await expect(sentry).toHaveAttribute("href", "/admin/api/users/sample-user/sentry");
  await expect(sentry).toHaveAttribute("target", "_blank");
  await expect(sentry).toHaveAttribute("rel", "noopener noreferrer");
  await page.getByRole("button",{name:"时间线"}).click();
  await expect(page).toHaveURL(/users\/sample-user\/timeline$/);
  await page.reload();
  const dialog=page.getByRole("dialog");
  await expect(dialog.getByRole("link",{name:"Sentry"})).toHaveAttribute("href", "/admin/api/users/sample-user/sentry");
  await expect(dialog.getByText("已交卷",{exact:true})).toBeVisible();
  await expect(dialog.getByText("155 ms")).toBeVisible();
  await expect(dialog.getByText("作答 bbbbbbbb")).toHaveCount(2);
  await expect(dialog.getByRole("link",{name:/查看 Trace/})).toHaveAttribute("href",
    `https://sentry.nj.cs.ac.cn:10062/organizations/sentry/explore/traces/trace/${trace}/?project=2&timestamp=${Date.parse(at)/1000}`);
  await expect(dialog.getByRole("link",{name:/会话审计/})).toHaveAttribute("href","/admin/sessions/demo-session");
  await dialog.getByRole("button",{name:"下一页"}).click();
  await expect(dialog.getByText("安装浏览器")).toBeVisible();
  await expect(dialog.getByRole("button",{name:"下一页"})).toBeDisabled();
});
