import assert from "node:assert/strict";
import test from "node:test";
import { auditSummary, auditTitle } from "../src/lib/audit.ts";

test("page audit distinguishes actual route, no network, and failure", () => {
  assert.equal(auditTitle({ type: "page_navigation" }), "页面访问");
  assert.equal(auditSummary({ audit: { route: "tunnel", route_reason: "network", outcome: "committed", http_status: 200 } }), "Tunnel · 网络请求 · 已打开 · HTTP 200");
  assert.equal(auditSummary({ audit: { route: "none", route_reason: "cache", outcome: "committed" } }), "未联网 · 缓存 · 已打开");
  assert.match(auditSummary({ audit: { route: "unknown", route_reason: "not_connected", outcome: "failed", net_error: -7 } }), /路径未知.*加载失败.*-7/);
});
test("leave reasons and legacy events remain readable", () => {
  assert.equal(auditSummary({ audit: { reason: "tab_closed" } }), "关闭考试标签页");
  assert.equal(auditSummary({ type: "background", details: "legacy detail" }), "legacy detail");
  assert.equal(auditTitle({ type: "custom_event" }), "custom_event");
});
test("window focus, visibility, and fullscreen audit events are formatted", () => {
  assert.equal(auditTitle({ type: "window_blur" }), "切换离开考试窗口");
  assert.equal(auditSummary({ audit: { reason: "deactivated" } }), "窗口失去焦点");
  assert.equal(auditTitle({ type: "window_focus" }), "切回考试窗口");
  assert.equal(auditSummary({ audit: { reason: "activated" } }), "窗口恢复焦点");
  assert.equal(auditTitle({ type: "window_visibility" }), "页面可见性变化");
  assert.equal(auditSummary({ audit: { reason: "occluded" } }), "窗口被遮挡");
  assert.equal(auditTitle({ type: "fullscreen_exited" }), "退出全屏");
  assert.equal(auditSummary({ audit: { reason: "exited" } }), "窗口已退出全屏");
});
