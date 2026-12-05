/**
 * Low-water & deactivation Webhook alerts for GPT号池.
 *
 * Sends sanitized, credential-free status summaries (counts only — never
 * emails, passwords, TOTP secrets, JWTs, or proxy credentials) to Feishu,
 * DingTalk, WeCom, Discord, Slack, or custom HTTP(S) webhooks.
 */

export function validateWebhookUrl(raw) {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (!value) return { ok: true, url: "" };
  if (/[\r\n\t\s]/.test(value) || value.length > 1024) {
    return { error: "告警 Webhook 地址格式不正确" };
  }
  let u;
  try { u = new URL(value); } catch {
    return { error: "告警 Webhook 地址格式不正确" };
  }
  if (!["http:", "https:"].includes(u.protocol) || !u.hostname || u.username || u.password) {
    return { error: "告警 Webhook 仅支持无认证的 http(s) URL" };
  }
  return { ok: true, url: value };
}

export function formatWebhookPayload(webhookUrl, title, lines) {
  const safeLines = Array.isArray(lines) ? lines.filter(Boolean).map(String) : [];
  const text = [title, ...safeLines].join("\n");
  let host = "";
  try { host = new URL(webhookUrl).hostname.toLowerCase(); } catch {}
  if (host.includes("feishu.cn") || host.includes("larksuite.com")) {
    return { msg_type: "text", content: { text } };
  }
  if (host.includes("dingtalk.com") || host.includes("qyapi.weixin.qq.com")) {
    return { msgtype: "text", text: { content: text } };
  }
  if (host.includes("discord.com") || host.includes("discordapp.com")) {
    return { content: text };
  }
  return { text, content: text, title, lines: safeLines };
}

let lastAlertSentAt = 0;

export function resetAlertCooldownForTest() {
  lastAlertSentAt = 0;
}

export async function evaluateAndSendAlert({
  settings,
  quotaStats,
  sweepSummary = null,
  force = false,
  testMode = false,
  fetcher = fetch,
  nowMs = Date.now(),
} = {}) {
  const alerts = settings?.alerts || {};
  const check = validateWebhookUrl(alerts.webhookUrl);
  const url = check.ok ? check.url : "";
  if (!url) return { sent: false, skipped: true, reason: "no_webhook" };
  if (!force && !testMode && alerts.enabled !== true) {
    return { sent: false, skipped: true, reason: "disabled" };
  }

  const reasons = [];
  const total = Number(quotaStats?.total ?? 0);
  const active = Number(quotaStats?.active ?? 0);
  const limited = Number(quotaStats?.limited ?? 0);
  const needsRenew = Number(quotaStats?.needsRenew ?? 0);
  const totalQuota = Number(quotaStats?.totalQuota ?? 0);
  const deactivated = Math.max(Number(quotaStats?.deactivated ?? 0), Number(sweepSummary?.deactivated ?? 0));

  if (testMode) {
    reasons.push("测试告警连通性正常");
  } else {
    const minActive = Number(alerts.minActiveAccounts ?? 0);
    const minQuota = Number(alerts.minTotalQuota ?? 0);
    if (minActive > 0 && active < minActive) {
      reasons.push(`可用账号偏低：当前 ${active} / 总计 ${total}（告警阈值 ${minActive}）`);
    }
    if (minQuota > 0 && totalQuota < minQuota) {
      reasons.push(`剩余生图总额度偏低：当前 ${totalQuota}（告警阈值 ${minQuota}）`);
    }
    if (alerts.alertOnDeactivated !== false && deactivated > 0) {
      reasons.push(`检测到 ${deactivated} 个已封禁/停用失效号（account_deactivated）`);
    }
    if (Number(sweepSummary?.renewFailed ?? 0) > 0) {
      reasons.push(`定时临期续签失败 ${sweepSummary.renewFailed} 个账号`);
    }
    if (!reasons.length) {
      return { sent: false, skipped: true, reason: "healthy" };
    }
    const cooldownMs = Math.max(1, Number(alerts.cooldownMinutes ?? 60)) * 60_000;
    if (!force && lastAlertSentAt > 0 && nowMs - lastAlertSentAt < cooldownMs) {
      return { sent: false, skipped: true, reason: "cooldown", reasons };
    }
  }

  const title = testMode ? "【GPT号池】Webhook 测试通知" : "【GPT号池】号池水位/异常告警";
  const lines = [
    ...reasons.map((r) => `- ${r}`),
    `状态概览：总计 ${total} · 可用 ${active} · 限流 ${limited} · 待续期 ${needsRenew} · 剩余额度 ${totalQuota}`,
    `时间：${new Date(nowMs).toISOString()}`,
  ];
  const body = JSON.stringify(formatWebhookPayload(url, title, lines));
  try {
    const resp = await fetcher(url, {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8" },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    if (resp.ok) {
      if (!testMode) lastAlertSentAt = nowMs;
      return { sent: true, skipped: false, status: resp.status, reasons };
    }
    return { sent: false, skipped: false, status: resp.status, reason: `http_${resp.status}`, reasons };
  } catch {
    return { sent: false, skipped: false, status: 0, reason: "network_error", reasons };
  }
}
