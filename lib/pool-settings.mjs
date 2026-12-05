/**
 * Local non-secret settings for the GPT号池 pool.
 *
 * Stores the rotation strategy and the scheduled quota-check schedule in
 * `poolDir()/pool-settings.json` (0600). Nothing here is a credential: no email,
 * password, TOTP seed, token or proxy URL ever reaches this file.
 */
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { poolDir } from "./pool-vault.mjs";
import { validateProxyUrl } from "./credentials.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { validateWebhookUrl } from "./pool-alerts.mjs";

const SETTINGS_FILE = "pool-settings.json";
const FORMAT_VERSION = 1;

/** Rotation strategies, in the order the GUI offers them. */
export const ROTATION_STRATEGIES = Object.freeze(["preferred", "roundRobin", "quotaFirst"]);

const MIN_SWEEP_MINUTES = 5;
const MAX_SWEEP_MINUTES = 24 * 60;
const MIN_RENEW_BEFORE_HOURS = 1;
const MAX_RENEW_BEFORE_HOURS = 24 * 7;
const MIN_MAX_RENEW_PER_SWEEP = 1;
const MAX_MAX_RENEW_PER_SWEEP = 50;
const MAX_PROXY_POOL_SIZE = 64;
const SLOT_TAG_RE = /^s[0-9a-f]{10}$/;
const MAX_PRIORITY_SLOTS = 1000;
let proxyRoundRobinCursor = 0;

function cleanPrioritySlots(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const raw of list) {
    const tag = typeof raw === "string" ? raw.trim().toLowerCase() : "";
    if (!SLOT_TAG_RE.test(tag) || seen.has(tag)) continue;
    seen.add(tag);
    out.push(tag);
    if (out.length >= MAX_PRIORITY_SLOTS) break;
  }
  return out;
}

function cleanSingleProxy(value) {
  const check = validateProxyUrl(value);
  return check.ok ? check.proxy : "";
}

function cleanProxyPool(list) {
  const rawList = Array.isArray(list)
    ? list
    : (typeof list === "string" ? list.split(/[\r\n,]+/) : []);
  const seen = new Set();
  const out = [];
  for (const item of rawList) {
    const check = validateProxyUrl(item);
    if (!check.ok || !check.proxy || seen.has(check.proxy)) continue;
    seen.add(check.proxy);
    out.push(check.proxy);
    if (out.length >= MAX_PROXY_POOL_SIZE) break;
  }
  return out;
}

/** Validate user-supplied proxy patch strictly so GUI typos fail with a clear 400. */
export function validateProxySettingsInput(proxyPatch) {
  if (!proxyPatch || typeof proxyPatch !== "object") return { ok: true };
  if (proxyPatch.defaultProxy !== undefined) {
    const check = validateProxyUrl(proxyPatch.defaultProxy);
    if (check.error) return { error: `默认代理无效：${check.error}` };
  }
  if (proxyPatch.proxyPool !== undefined) {
    const rawList = Array.isArray(proxyPatch.proxyPool)
      ? proxyPatch.proxyPool
      : (typeof proxyPatch.proxyPool === "string" ? proxyPatch.proxyPool.split(/[\r\n]+/) : null);
    if (!rawList) return { error: "代理池格式不正确" };
    let count = 0;
    for (let i = 0; i < rawList.length; i++) {
      const line = String(rawList[i] ?? "").trim();
      if (!line) continue;
      count++;
      if (count > MAX_PROXY_POOL_SIZE) return { error: `代理池最多支持 ${MAX_PROXY_POOL_SIZE} 个地址` };
      const check = validateProxyUrl(line);
      if (check.error) return { error: `代理池第 ${i + 1} 行无效：${check.error}` };
    }
  }
  return { ok: true };
}

/**
 * Resolve the effective HTTP(S) proxy URL for a given account.
 * Priority: explicit override > proxyPool (sticky by slot hash or round-robin) > defaultProxy > "".
 */
export function resolveAccountProxy(settings, emailOrSlotTag = "", overrideProxy = "") {
  const explicit = typeof overrideProxy === "string" ? overrideProxy.trim() : "";
  if (explicit) return explicit;
  const cfg = normalizeSettings(settings).proxy;
  if (cfg.proxyPool.length > 0) {
    let slot = "";
    if (typeof emailOrSlotTag === "string") {
      const trimmed = emailOrSlotTag.trim();
      if (SLOT_TAG_RE.test(trimmed.toLowerCase())) slot = trimmed.toLowerCase();
      else if (trimmed.includes("@")) slot = accountSlotTag(trimmed);
    }
    if (cfg.stickyBySlot && slot) {
      const hash = Number.parseInt(slot.slice(1, 9), 16);
      if (Number.isFinite(hash)) {
        return cfg.proxyPool[Math.abs(hash) % cfg.proxyPool.length];
      }
    }
    const idx = proxyRoundRobinCursor++ % cfg.proxyPool.length;
    return cfg.proxyPool[idx];
  }
  return cfg.defaultProxy || "";
}

export function validateAlertsSettingsInput(alertsPatch) {
  if (!alertsPatch || typeof alertsPatch !== "object") return { ok: true };
  if (alertsPatch.webhookUrl !== undefined) {
    const check = validateWebhookUrl(alertsPatch.webhookUrl);
    if (check.error) return { error: check.error };
  }
  return { ok: true };
}

export function createDefaultSettings() {
  return {
    version: FORMAT_VERSION,
    rotation: {
      // "preferred" keeps upstream's original behaviour (the pinned slot first);
      // "roundRobin" spreads calls across every account;
      // "quotaFirst" prefers accounts with the most remaining quota.
      strategy: "preferred",
      // Skip accounts whose quota is 0 or whose cool-down is still running.
      // This is what stops a dead account from leading every request.
      skipRateLimited: true,
      // Honour Magpie's per-account "preferred" pin. Off = pure rotation.
      respectPreferredSlot: true,
      // Slot hashes marked "优先使用" in the account list. Accounts in this set
      // are always scheduled ahead of regular accounts (within the active strategy).
      prioritySlots: [],
    },
    sweep: {
      // Background re-check of each account's remaining image quota.
      enabled: true,
      // 0 means "only when the plugin host starts".
      intervalMinutes: 30,
      // Accounts checked this recently are left alone by a sweep.
      staleAfterMinutes: 120,
      // Do not sweep while an import/edit batch is running.
      pauseDuringImport: true,
      // Proactively renew tokens nearing expiration during sweeps to prevent mass expiry.
      autoRenewEnabled: true,
      // Renew accounts whose access token expires within this many hours.
      renewBeforeHours: 24,
      // Cap staggered auto-renewals per sweep cycle to avoid auth bursts.
      maxRenewPerSweep: 5,
    },
    proxy: {
      // Optional default unauthenticated http(s) proxy persisted locally.
      defaultProxy: "",
      // Optional pool of unauthenticated http(s) proxies for multi-egress distribution.
      proxyPool: [],
      // Keep each account pinned to the same proxy entry by slot hash.
      stickyBySlot: true,
    },
    alerts: {
      enabled: false,
      webhookUrl: "",
      minActiveAccounts: 20,
      minTotalQuota: 200,
      alertOnDeactivated: true,
      cooldownMinutes: 60,
    },
  };
}

export function defaultSettingsFile() {
  return join(poolDir(), SETTINGS_FILE);
}

function clampInt(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  const t = Math.trunc(n);
  if (t < min) return min;
  if (t > max) return max;
  return t;
}

function cleanStrategy(value, fallback) {
  const raw = typeof value === "string" ? value.trim() : "";
  return ROTATION_STRATEGIES.includes(raw) ? raw : fallback;
}

/** Coerce whatever is on disk into a valid settings object. Never throws. */
export function normalizeSettings(parsed) {
  const base = createDefaultSettings();
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return base;

  const rotation = parsed.rotation && typeof parsed.rotation === "object" ? parsed.rotation : {};
  const sweep = parsed.sweep && typeof parsed.sweep === "object" ? parsed.sweep : {};
  const proxy = parsed.proxy && typeof parsed.proxy === "object" ? parsed.proxy : {};
  const alerts = parsed.alerts && typeof parsed.alerts === "object" ? parsed.alerts : {};

  base.rotation.strategy = cleanStrategy(rotation.strategy, base.rotation.strategy);
  base.rotation.skipRateLimited =
    typeof rotation.skipRateLimited === "boolean" ? rotation.skipRateLimited : base.rotation.skipRateLimited;
  base.rotation.respectPreferredSlot =
    typeof rotation.respectPreferredSlot === "boolean"
      ? rotation.respectPreferredSlot
      : base.rotation.respectPreferredSlot;
  base.rotation.prioritySlots = cleanPrioritySlots(rotation.prioritySlots);

  base.sweep.enabled = typeof sweep.enabled === "boolean" ? sweep.enabled : base.sweep.enabled;
  base.sweep.intervalMinutes = clampInt(
    sweep.intervalMinutes, 0, MAX_SWEEP_MINUTES, base.sweep.intervalMinutes);
  base.sweep.staleAfterMinutes = clampInt(
    sweep.staleAfterMinutes, MIN_SWEEP_MINUTES, MAX_SWEEP_MINUTES, base.sweep.staleAfterMinutes);
  base.sweep.pauseDuringImport =
    typeof sweep.pauseDuringImport === "boolean" ? sweep.pauseDuringImport : base.sweep.pauseDuringImport;
  base.sweep.autoRenewEnabled =
    typeof sweep.autoRenewEnabled === "boolean" ? sweep.autoRenewEnabled : base.sweep.autoRenewEnabled;
  base.sweep.renewBeforeHours = clampInt(
    sweep.renewBeforeHours, MIN_RENEW_BEFORE_HOURS, MAX_RENEW_BEFORE_HOURS, base.sweep.renewBeforeHours);
  base.sweep.maxRenewPerSweep = clampInt(
    sweep.maxRenewPerSweep, MIN_MAX_RENEW_PER_SWEEP, MAX_MAX_RENEW_PER_SWEEP, base.sweep.maxRenewPerSweep);

  base.proxy.defaultProxy = cleanSingleProxy(proxy.defaultProxy);
  base.proxy.proxyPool = cleanProxyPool(proxy.proxyPool);
  base.proxy.stickyBySlot =
    typeof proxy.stickyBySlot === "boolean" ? proxy.stickyBySlot : base.proxy.stickyBySlot;

  base.alerts.enabled = typeof alerts.enabled === "boolean" ? alerts.enabled : base.alerts.enabled;
  const wh = validateWebhookUrl(alerts.webhookUrl);
  base.alerts.webhookUrl = wh.ok ? wh.url : "";
  base.alerts.minActiveAccounts = clampInt(alerts.minActiveAccounts, 0, 1000, base.alerts.minActiveAccounts);
  base.alerts.minTotalQuota = clampInt(alerts.minTotalQuota, 0, 100000, base.alerts.minTotalQuota);
  base.alerts.alertOnDeactivated =
    typeof alerts.alertOnDeactivated === "boolean" ? alerts.alertOnDeactivated : base.alerts.alertOnDeactivated;
  base.alerts.cooldownMinutes = clampInt(alerts.cooldownMinutes, 5, 24 * 60, base.alerts.cooldownMinutes);
  return base;
}

/**
 * Merge a partial update into current settings, re-normalizing so an invalid
 * value falls back instead of corrupting the file.
 */
export function mergeSettings(current, patch) {
  const base = normalizeSettings(current);
  if (!patch || typeof patch !== "object") return base;
  const merged = {
    rotation: { ...base.rotation, ...(patch.rotation && typeof patch.rotation === "object" ? patch.rotation : {}) },
    sweep: { ...base.sweep, ...(patch.sweep && typeof patch.sweep === "object" ? patch.sweep : {}) },
    proxy: { ...base.proxy, ...(patch.proxy && typeof patch.proxy === "object" ? patch.proxy : {}) },
    alerts: { ...base.alerts, ...(patch.alerts && typeof patch.alerts === "object" ? patch.alerts : {}) },
  };
  return normalizeSettings(merged);
}

/** Add or remove a slot hash from the priority pool list. */
export function togglePrioritySlot(current, slotTag, enabled) {
  const base = normalizeSettings(current);
  const tag = typeof slotTag === "string" ? slotTag.trim().toLowerCase() : "";
  if (!SLOT_TAG_RE.test(tag)) return base;
  const list = base.rotation.prioritySlots.filter((s) => s !== tag);
  if (enabled) list.push(tag);
  return normalizeSettings({
    ...base,
    rotation: { ...base.rotation, prioritySlots: list },
  });
}

let pending = Promise.resolve();
function exclusive(work) {
  const run = pending.then(work, work);
  pending = run.catch(() => {});
  return run;
}

export async function readSettings({ file = undefined } = {}) {
  const target = file === false ? null : file !== undefined ? file : defaultSettingsFile();
  if (!target) return createDefaultSettings();
  return exclusive(async () => {
    try {
      const raw = await readFile(target, "utf8");
      return normalizeSettings(JSON.parse(raw));
    } catch {
      return createDefaultSettings();
    }
  });
}

export async function writeSettings(next, { file = undefined } = {}) {
  const target = file === false ? null : file !== undefined ? file : defaultSettingsFile();
  const normalized = normalizeSettings(next);
  if (!target) return normalized;
  return exclusive(async () => {
    const dir = dirname(target);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const tmp = `${target}.${randomBytes(6).toString("hex")}.tmp`;
    try {
      await writeFile(tmp, JSON.stringify(normalized, null, 2), { mode: 0o600, flag: "wx" });
      await rename(tmp, target);
    } finally {
      await rm(tmp, { force: true }).catch(() => {});
    }
    return normalized;
  });
}
