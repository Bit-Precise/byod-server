import type { components } from "../api/generated";

type Event = components["schemas"]["Event"];
const types: Record<string, string> = {
  page_navigation: "页面访问", page_redirect: "页面重定向",
  exam_entered: "进入考试页面", exam_left: "离开考试",
  window_blur: "切换离开考试窗口", window_focus: "切回考试窗口",
  window_visibility: "页面可见性变化",
  fullscreen_entered: "进入全屏", fullscreen_exited: "退出全屏",
  exam_started: "考试开始", exam_completed: "已交卷", session_expired: "心跳超时结束",
};
const routes: Record<string, string> = {
  tunnel: "Tunnel", direct: "直连", proxy: "系统代理", none: "未联网", unknown: "路径未知",
};
const reasons: Record<string, string> = {
  started: "开始", background: "切到后台", tab_closed: "关闭考试标签页",
  renderer_gone: "页面进程退出", expired: "考试到时", control_page: "返回考试控制页",
  policy_cleared: "清除考试策略", session_replaced: "切换考试会话",
  deactivated: "窗口失去焦点", activated: "窗口恢复焦点",
  occluded: "窗口被遮挡", hidden: "页面已隐藏", visible: "页面恢复可见",
  entered: "窗口已进入全屏", exited: "窗口已退出全屏",
  network: "网络请求", cache: "缓存", same_document: "同页跳转",
  back_forward_cache: "前进/后退缓存", service_worker: "Service Worker 响应",
  not_connected: "无可确认的网络响应", non_http: "非 HTTP 页面", unknown: "未知",
};
const outcomes: Record<string, string> = {
  committed: "已打开", failed: "加载失败", cancelled: "已取消", redirect: "重定向",
};
export function auditTitle(event: Event): string { return types[event.type] || event.type; }
export function auditSummary(event: Event): string {
  const a = event.audit;
  if (!a) return event.details || "无附加信息";
  return [a.route && (routes[a.route] || a.route),
    a.route_reason && reasons[a.route_reason], a.outcome && outcomes[a.outcome],
    a.reason && reasons[a.reason], a.http_status && `HTTP ${a.http_status}`,
    a.net_error && `网络错误 ${a.net_error}`].filter(Boolean).join(" · ");
}
