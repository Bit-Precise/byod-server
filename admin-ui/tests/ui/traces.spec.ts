import { test, expect } from "@playwright/test";

test("trace switches are independent, protected by CSRF and persist on reload", async ({ page }) => {
  let selection = {installer:true,startup:true,login:true,exam_list:true,exam_start:true,xhttp:true,crash:true};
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
  await expect(switches).toHaveCount(7);
  const tunnel = page.getByRole("switch",{name:"XHTTP 隧道"});
  await tunnel.click();
  await page.getByRole("button",{name:"保存设置"}).click();
  await expect(page.getByText("已保存")).toBeVisible();
  expect(selection.xhttp).toBe(false);
  await page.reload();
  await expect(tunnel).not.toBeChecked();
  await expect(page.getByRole("switch",{name:"开始考试"})).toBeChecked();
  await expect(page.getByRole("button",{name:"保存设置"})).toBeDisabled();
});
