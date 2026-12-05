/**
 * Local non-secret quota and image call statistics store.
 *
 * Keyed strictly by `accountSlotTag(email)` (`s<sha256-prefix>`). Never writes raw
 * emails, passwords, TOTP secrets, JWTs, or URLs to disk. Uses serialized atomic
 * writes inside `poolDir()/pool-stats.json` (or an isolated in-memory store).
 */
import { randomBytes } from "node:crypto";
import { chmod, mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { accessTokenState, safeAccountName } from "./credentials.mjs";
import { IMAGE_MODEL_IDS } from "./chatgpt-web-image.mjs";
import { normalizeImageHistory, readImageHistory, recordImageHistory, summarizeImageHistory } from "./image-history.mjs";
import { accountCapabilities } from "./pool-capabilities.mjs";
import { accountSlotTag, formatAccountSlotLabel } from "./pool-connection.mjs";
import { publicPoolEvent } from "./pool-event.mjs";
import { poolDir } from "./pool-vault.mjs";
import { withVaultLock } from "./vault-lock.mjs";

const STATS_FILE = "pool-stats.json";
const FORMAT_VERSION = 2;
const SLOT_TAG_RE = /^s[0-9a-f]{10}$/;

/**
 * Fallback cool-down when upstream reports a rate limit without a usable reset
 * time (e.g. the Free-plan cap phrased as "上限将在 23小时 后重置"). Without a
 * `limitedUntil` the account is never considered rate-limited, so it keeps
 * being picked first and every request hits the same dead slot.
 */
const DEFAULT_RATE_LIMIT_COOLDOWN_SEC = 10 * 60;
const MAX_COOLDOWN_SEC = 7 * 24 * 60 * 60;
const FORBIDDEN_COOLDOWN_SEC = 60;
const TIMEOUT_BACKOFF_SECS = [10, 20, 30, 60];

function transientErrorCooldownSeconds(httpStatus, errorText, consecutiveFails) {
  const status = Number(httpStatus || 0);
  const err = String(errorText || "").toLowerCase();
  const fails = Math.max(1, Number(consecutiveFails || 1));

  if (status === 403 || err.includes("forbidden")) {
    return Math.min(MAX_COOLDOWN_SEC, FORBIDDEN_COOLDOWN_SEC * Math.pow(2, Math.min(fails - 1, 2)));
  }
  if (
    status === 504 || status === 502 || status === 503 || status === 500 ||
    err.includes("timeout") || err.includes("worker_error") || err.includes("crashed")
  ) {
    return TIMEOUT_BACKOFF_SECS[Math.min(fails - 1, TIMEOUT_BACKOFF_SECS.length - 1)];
  }
  return 0;
}

let pending = Promise.resolve();
function exclusive(work) {
  const run = pending.then(work, work);
  pending = run.catch(() => {});
  return run;
}

export function defaultStatsFile() {
  return join(poolDir(), STATS_FILE);
}

export function createEmptyStats() {
  return {
    version: FORMAT_VERSION,
    totals: { successCalls: 0, failCalls: 0 },
    accounts: {},
  };
}

export function sanitizeStatsMessage(message, limit = 180) {
  const cleaned = String(message || "")
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?/g, "[redacted-token]")
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[redacted-email]")
    .replace(/https?:\/\/[^\s"'<>]+/gi, "[url]")
    .replace(/[\r\n\0\t]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.slice(0, limit);
}

function cleanIso(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  const ms = Date.parse(value.trim());
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

function cleanCount(value) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.trunc(n) : 0;
}

export function cleanQuota(value) {
  if (typeof value === "string" && /^\d+$/.test(value.trim())) value = Number(value);
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function upstreamReset(restoreAt, retryAfter) {
  const seconds = cleanQuota(retryAfter);
  const ms = Date.now() + Math.ceil(seconds * 1000);
  const explicit = typeof restoreAt === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(restoreAt) ? cleanIso(restoreAt) : null;
  return explicit || (seconds > 0 && Number.isFinite(new Date(ms).getTime()) ? new Date(ms).toISOString() : null);
}

function cleanPlanType(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().slice(0, 32);
  return /^[a-zA-Z0-9._ -]+$/.test(trimmed) ? trimmed : null;
}

const RECENT_OUTCOME_WINDOW = 20;

function cleanRecentOutcomes(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (const item of value) {
    if (item === 1 || item === true) out.push(1);
    else if (item === 0 || item === false) out.push(0);
  }
  return out.length > RECENT_OUTCOME_WINDOW ? out.slice(-RECENT_OUTCOME_WINDOW) : out;
}

function normalizeAccountEntry(entry) {
  const src = entry && typeof entry === "object" ? entry : {};
  return {
    imageGeneration: typeof src.imageGeneration === "string" && /^[a-f0-9]{64}$/.test(src.imageGeneration) ? src.imageGeneration : null,
    imageModels: IMAGE_MODEL_IDS.filter(id => Array.isArray(src.imageModels) && src.imageModels.includes(id)),
    imageRejected: src.imageRejected === true,
    imageQuota: cleanQuota(src.imageQuota),
    observedRemaining: cleanQuota(src.observedRemaining),
    lastConfirmedAt: cleanIso(src.lastConfirmedAt),
    lastQuotaSuccessAt: cleanIso(src.lastQuotaSuccessAt),
    requiresAuthorization: src.requiresAuthorization === true,
    deactivated: src.deactivated === true || /account_deactivated|deleted or deactivated|已被.*封禁/i.test(src.quotaError || ""),
    exhausted: src.exhausted === true,
    quotaRejected: src.quotaRejected === true || /网页端拒绝访问 \(403\)/.test(src.quotaError || ""),
    quotaOmitted: src.quotaOmitted === true,
    hasImageLimit: typeof src.hasImageLimit === "boolean" ? src.hasImageLimit : null,
    planType: cleanPlanType(src.planType),
    restoreAt: cleanIso(src.restoreAt),
    limitedUntil: cleanIso(src.limitedUntil),
    quotaCheckedAt: cleanIso(src.quotaCheckedAt),
    quotaError: typeof src.quotaError === "string" && src.quotaError.trim()
      ? sanitizeStatsMessage(src.quotaError)
      : null,
    lastCallError: sanitizeStatsMessage(src.lastCallError) || null,
    consecutiveFails: cleanCount(src.consecutiveFails),
    cooldownUntil: cleanIso(src.cooldownUntil),
    successCalls: cleanCount(src.successCalls),
    failCalls: cleanCount(src.failCalls),
    recentOutcomes: cleanRecentOutcomes(src.recentOutcomes),
    lastUsedAt: cleanIso(src.lastUsedAt),
  };
}

function normalizeStats(parsed) {
  const base = createEmptyStats();
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return base;
  base.totals = {
    successCalls: cleanCount(parsed.totals?.successCalls),
    failCalls: cleanCount(parsed.totals?.failCalls),
  };
  const imageDaily = normalizeImageHistory(parsed.imageDaily);
  if (imageDaily) base.imageDaily = imageDaily;
  if (parsed.accounts && typeof parsed.accounts === "object" && !Array.isArray(parsed.accounts)) {
    for (const [slotTag, entry] of Object.entries(parsed.accounts)) {
      if (!SLOT_TAG_RE.test(slotTag)) continue;
      const rec = normalizeAccountEntry(entry);
      if (parsed.version !== FORMAT_VERSION) {
        // v1 decremented imageQuota in place and overwrote quotaCheckedAt on failure.
        if (rec.imageQuota === 0 && !rec.limitedUntil && !rec.restoreAt) rec.imageQuota = null;
        rec.exhausted = rec.imageQuota === 0;
        if (!rec.quotaError) rec.lastQuotaSuccessAt = rec.quotaCheckedAt;
        if (!rec.successCalls && !rec.quotaError && rec.imageQuota !== null) {
          rec.observedRemaining = rec.imageQuota;
          rec.lastConfirmedAt = rec.quotaCheckedAt;
        }
        if (rec.exhausted && !rec.limitedUntil) rec.limitedUntil = rec.restoreAt || rec.quotaCheckedAt || new Date(0).toISOString();
        rec.requiresAuthorization ||= /unauthorized|mfa_verify_failed|鉴权 401|重新授权/i.test(rec.quotaError || "");
      }
      base.accounts[slotTag] = rec;
    }
  }
  return base;
}

function resolveTargetSlot(emailOrTag, explicitTag = "") {
  if (typeof explicitTag === "string" && SLOT_TAG_RE.test(explicitTag)) return explicitTag;
  if (typeof emailOrTag === "string") {
    const trimmed = emailOrTag.trim();
    if (SLOT_TAG_RE.test(trimmed)) return trimmed;
    if (trimmed.includes("@")) return accountSlotTag(trimmed);
  }
  return "";
}

const diskStatsCache = new Map();
const pendingDiskBatches = new Map();

async function readFromDisk(file, { bypassCache = false } = {}) {
  try {
    const st = await stat(file);
    const cached = !bypassCache ? diskStatsCache.get(file) : null;
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      return normalizeStats(cached.stats);
    }
    const raw = await readFile(file, "utf8");
    const parsed = normalizeStats(JSON.parse(raw));
    diskStatsCache.set(file, { mtimeMs: st.mtimeMs, size: st.size, stats: parsed });
    return normalizeStats(parsed);
  } catch {
    diskStatsCache.delete(file);
    return createEmptyStats();
  }
}

async function writeToDisk(file, stats) {
  const dir = dirname(file);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.${randomBytes(6).toString("hex")}.tmp`;
  const normalized = normalizeStats(stats);
  const payload = JSON.stringify(normalized, null, 2);
  try {
    await writeFile(tmp, payload, { mode: 0o600, flag: "wx" });
    await rename(tmp, file);
    try { await chmod(file, 0o600); } catch {}
    try {
      const st = await stat(file);
      diskStatsCache.set(file, { mtimeMs: st.mtimeMs, size: st.size, stats: normalized });
    } catch {
      diskStatsCache.delete(file);
    }
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
}

function resolveStoreTarget({ statsFile, statsStore } = {}) {
  if (statsStore && typeof statsStore === "object") return { memory: statsStore, file: null };
  if (statsFile === false || statsFile === null) return { memory: null, file: null };
  if (typeof statsFile === "string" && statsFile) return { memory: null, file: statsFile };
  return { memory: null, file: defaultStatsFile() };
}

export async function readPoolStats(opts = {}) {
  const { memory, file } = resolveStoreTarget(opts);
  if (memory) {
    if (!memory.state) memory.state = createEmptyStats();
    return normalizeStats(memory.state);
  }
  if (!file) return createEmptyStats();
  const batch = pendingDiskBatches.get(file);
  if (batch?.running) {
    await batch.running.catch(() => {});
  }
  return readFromDisk(file);
}

function historyEventsFile(opts) {
  if (opts.eventsFile !== undefined) return opts.eventsFile;
  const { file } = resolveStoreTarget(opts);
  return file ? join(dirname(file), "pool-events.jsonl") : null;
}

export async function readDailyImageStats({ days = 14, nowMs = Date.now(), ...opts } = {}) {
  const stats = await readPoolStats(opts);
  const history = stats.imageDaily ?? await readImageHistory(historyEventsFile(opts), nowMs);
  return summarizeImageHistory(history, days, nowMs);
}

/**
 * Group-commit concurrent disk mutations to pool-stats.json: if multiple
 * image calls finish while a write lock is active, their mutators coalesce
 * into a single lock + atomic rename cycle while every caller still awaits
 * full on-disk durability.
 */
function enqueueDiskMutation(file, mutator) {
  let state = pendingDiskBatches.get(file);
  if (!state) {
    state = { queued: [], running: null };
    pendingDiskBatches.set(file, state);
  }
  return new Promise((resolve, reject) => {
    state.queued.push({ mutator, resolve, reject });
    if (state.running) return;
    const drain = async () => {
      try {
        while (state.queued.length > 0) {
          const batch = state.queued.splice(0, state.queued.length);
          try {
            const finalStats = await withVaultLock(dirname(file), "stats", async () => {
              let current = await readFromDisk(file, { bypassCache: true });
              for (const item of batch) {
                try {
                  current = normalizeStats((await item.mutator(current)) || current);
                } catch (err) {
                  item.err = err;
                }
              }
              await writeToDisk(file, current);
              return current;
            });
            for (const item of batch) {
              if (item.err) item.reject(item.err);
              else item.resolve(normalizeStats(finalStats));
            }
          } catch (err) {
            for (const item of batch) item.reject(err);
          }
        }
      } finally {
        state.running = null;
        if (state.queued.length === 0) pendingDiskBatches.delete(file);
      }
    };
    state.running = drain();
  });
}

async function updatePoolStats(mutator, opts = {}) {
  const { memory, file } = resolveStoreTarget(opts);
  if (memory) {
    if (!memory.state) memory.state = createEmptyStats();
    return exclusive(async () => {
      const current = normalizeStats(memory.state);
      memory.state = normalizeStats((await mutator(current)) || current);
      return memory.state;
    });
  }
  if (!file) {
    const current = createEmptyStats();
    return normalizeStats((await mutator(current)) || current);
  }
  return enqueueDiskMutation(file, mutator);
}

export function createInMemoryStatsStore() {
  return { state: createEmptyStats() };
}

export async function recordQuotaCheck({
  email = "",
  slotTag = "",
  quota = null,
  restoreAt = null,
  hasImageLimit = null,
  planType = null,
  error = null,
  rateLimited = false,
  retryAfter = null,
  httpStatus = null,
  baseline = null,
} = {}, opts = {}) {
  const tag = resolveTargetSlot(email, slotTag);
  if (!tag) return null;
  const checkedAt = new Date().toISOString();
  return updatePoolStats((stats) => {
    const prev = normalizeAccountEntry(stats.accounts[tag]);
    if (error && !rateLimited) {
      const seconds = Number(httpStatus) === 401 ? 0 : transientErrorCooldownSeconds(httpStatus, error, prev.consecutiveFails + 1) || 60;
      stats.accounts[tag] = normalizeAccountEntry({
        ...prev,
        quotaCheckedAt: checkedAt,
        quotaRejected: prev.quotaRejected || Number(httpStatus) === 403,
        requiresAuthorization: prev.requiresAuthorization || Number(httpStatus) === 401,
        deactivated: prev.deactivated || /account_deactivated|deleted or deactivated|已被.*封禁/i.test(String(error || "")),
        cooldownUntil: seconds ? new Date(Math.max(Date.parse(prev.cooldownUntil) || 0, Date.now() + seconds * 1000)).toISOString() : prev.cooldownUntil,
        quotaError: sanitizeStatsMessage(error) || "额度查询失败",
      });
      return stats;
    }

    const numericQuota = rateLimited ? 0 : cleanQuota(quota);
    // A response that predates a generation denial must not lift its gate.
    if (baseline && prev.failCalls > cleanCount(baseline.failCalls) && prev.exhausted && numericQuota !== 0) return stats;
    const concurrentUses = baseline ? Math.max(0, prev.successCalls - cleanCount(baseline.successCalls)) : 0;
    const exhausted = numericQuota === 0;
    const cleanRestore = upstreamReset(restoreAt, retryAfter);
    const keepLimit = prev.exhausted && numericQuota === null;
    const plannedCheck = Date.now() + DEFAULT_RATE_LIMIT_COOLDOWN_SEC * 1000;
    let limitedUntil = null;
    if (exhausted) limitedUntil = cleanRestore || new Date(plannedCheck).toISOString();
    if (keepLimit) limitedUntil = new Date(Math.max(Date.parse(prev.limitedUntil) || 0, plannedCheck)).toISOString();
    stats.accounts[tag] = normalizeAccountEntry({
      ...prev,
      requiresAuthorization: false,
      deactivated: false,
      quotaRejected: prev.quotaRejected && !(numericQuota > 0),
      quotaOmitted: numericQuota === null,
      imageQuota: numericQuota === null ? (keepLimit ? 0 : null) : Math.max(0, numericQuota - concurrentUses),
      observedRemaining: rateLimited ? prev.observedRemaining : numericQuota ?? prev.observedRemaining,
      lastConfirmedAt: rateLimited || numericQuota === null ? prev.lastConfirmedAt : checkedAt,
      lastQuotaSuccessAt: checkedAt,
      exhausted: exhausted || keepLimit,
      hasImageLimit: typeof hasImageLimit === "boolean" ? hasImageLimit : prev.hasImageLimit,
      planType: planType || prev.planType,
      restoreAt: keepLimit ? prev.restoreAt : cleanRestore,
      limitedUntil,
      cooldownUntil: !exhausted && !keepLimit ? null : prev.cooldownUntil,
      consecutiveFails: !exhausted && !keepLimit ? 0 : prev.consecutiveFails,
      quotaCheckedAt: checkedAt,
      quotaError: null,
    });
    return stats;
  }, opts);
}

export async function recordImageCall({
  email = "",
  slotTag = "",
  success = false,
  model,
  observation,
  count = 1,
  rateLimited = false,
  retryAfter = null,
  httpStatus = null,
  error = "",
  deactivated = false,
  eventTime = Date.now(),
} = {}, opts = {}) {
  const tag = resolveTargetSlot(email, slotTag);
  const usedCount = Math.max(1, cleanCount(count) || 1);
  const nowIso = new Date(eventTime).toISOString();

  return updatePoolStats(async (stats) => {
    stats.imageDaily ??= await readImageHistory(historyEventsFile(opts), eventTime).catch(() => ({ coverageFrom: null, counts: {} }));
    recordImageHistory(stats.imageDaily, eventTime, success, usedCount);
    if (success) {
      stats.totals.successCalls += usedCount;
    } else {
      stats.totals.failCalls += 1;
    }
    if (!tag) return stats;

    const prev = normalizeAccountEntry(stats.accounts[tag]);
    if (observation && IMAGE_MODEL_IDS.includes(model)) {
      const { generation, channel } = observation;
      if (channel.status === "rejected") {
        Object.assign(prev, { imageGeneration: generation, imageRejected: true, imageModels: [] });
      } else if (success && Object.hasOwn(channel.models, model)) {
        const earlier = prev.imageGeneration === generation ? prev.imageModels : [];
        Object.assign(prev, { imageGeneration: generation, imageRejected: false, imageModels: [...earlier, model] });
      }
    }
    if (success) {
      let nextQuota = prev.imageQuota;
      if (typeof nextQuota === "number") {
        nextQuota = Math.max(0, nextQuota - usedCount);
      }
      stats.accounts[tag] = normalizeAccountEntry({
        ...prev,
        imageQuota: nextQuota,
        exhausted: nextQuota === 0,
        limitedUntil: nextQuota === 0 && !prev.exhausted ? nowIso : prev.limitedUntil,
        consecutiveFails: 0,
        cooldownUntil: null,
        requiresAuthorization: false,
        deactivated: false,
        lastCallError: null,
        successCalls: prev.successCalls + usedCount,
        recentOutcomes: [...prev.recentOutcomes, ...Array(Math.min(RECENT_OUTCOME_WINDOW, usedCount)).fill(1)].slice(-RECENT_OUTCOME_WINDOW),
        lastUsedAt: nowIso,
      });
      return stats;
    }

    let nextQuota = prev.imageQuota;
    let nextLimitedUntil = prev.limitedUntil;
    const reset = rateLimited ? upstreamReset(null, retryAfter) : null;
    const nextFails = prev.consecutiveFails + 1;
    let nextCooldownUntil = prev.cooldownUntil;
    if (rateLimited) {
      nextQuota = 0;
      nextLimitedUntil = reset || new Date(Date.now() + DEFAULT_RATE_LIMIT_COOLDOWN_SEC * 1000).toISOString();
    } else {
      const transientSec = transientErrorCooldownSeconds(httpStatus, error, nextFails);
      if (transientSec > 0) {
        nextCooldownUntil = new Date(Math.max(Date.parse(prev.cooldownUntil) || 0, Date.now() + transientSec * 1000)).toISOString();
      }
    }
    const isDeactivated = deactivated === true || /account_deactivated|deleted or deactivated|已被.*封禁/i.test(String(error || ""));
    stats.accounts[tag] = normalizeAccountEntry({
      ...prev,
      imageQuota: nextQuota,
      limitedUntil: nextLimitedUntil,
      consecutiveFails: nextFails,
      cooldownUntil: nextCooldownUntil,
      requiresAuthorization: prev.requiresAuthorization || isDeactivated,
      deactivated: prev.deactivated || isDeactivated,
      quotaError: isDeactivated ? "账号已被 OpenAI 封禁/停用（account_deactivated）" : prev.quotaError,
      exhausted: rateLimited || prev.exhausted,
      // Generation events can carry a duration inferred from free-form text.
      restoreAt: rateLimited ? null : prev.restoreAt,
      // Keep the last real reason on the row so the GUI can explain why this
      // account is parked, instead of silently discarding it.
      lastCallError: sanitizeStatsMessage(error) || null,
      failCalls: prev.failCalls + 1,
      recentOutcomes: [...prev.recentOutcomes, 0].slice(-RECENT_OUTCOME_WINDOW),
      lastUsedAt: nowIso,
    });
    return stats;
  }, opts);
}

export async function resetCallStats({ email = "", slotTag = "", all = false } = {}, opts = {}) {
  const tag = all ? "" : resolveTargetSlot(email, slotTag);
  if (!all && !tag) return null;
  return updatePoolStats((stats) => {
    const clearOne = (entry) => normalizeAccountEntry({
      ...entry,
      successCalls: 0,
      failCalls: 0,
      consecutiveFails: 0,
      recentOutcomes: [],
      lastCallError: null,
      cooldownUntil: null,
    });
    if (all) {
      stats.totals = { successCalls: 0, failCalls: 0 };
      for (const [k, rec] of Object.entries(stats.accounts)) {
        stats.accounts[k] = clearOne(rec);
      }
    } else if (stats.accounts[tag]) {
      stats.accounts[tag] = clearOne(stats.accounts[tag]);
    }
    return stats;
  }, opts);
}

export async function removeAccountStats(emailOrTag, opts = {}) {
  const tag = resolveTargetSlot(emailOrTag);
  if (!tag) return null;
  return updatePoolStats((stats) => {
    delete stats.accounts[tag];
    return stats;
  }, opts);
}

export function isAccountRateLimited(email, stats, { nowMs = Date.now() } = {}) {
  const tag = resolveTargetSlot(email);
  if (!tag) return false;
  const entry = stats?.accounts?.[tag];
  if (!entry || cleanQuota(entry.imageQuota) !== 0) return false;
  const resetIso = cleanIso(entry.limitedUntil) || cleanIso(entry.restoreAt);
  if (!resetIso) return true;
  const resetMs = Date.parse(resetIso);
  return !Number.isFinite(resetMs) || resetMs > nowMs;
}

export function isAccountCoolingDown(email, stats, { nowMs = Date.now() } = {}) {
  const tag = resolveTargetSlot(email);
  if (!tag) return false;
  const entry = stats?.accounts?.[tag];
  const untilIso = cleanIso(entry?.cooldownUntil);
  if (!untilIso) return false;
  const untilMs = Date.parse(untilIso);
  return Number.isFinite(untilMs) && untilMs > nowMs;
}

export function isAccountUnavailable(email, stats, { nowMs = Date.now() } = {}) {
  const rec = stats?.accounts?.[resolveTargetSlot(email)];
  return rec?.deactivated === true || rec?.requiresAuthorization === true || isAccountRateLimited(email, stats, { nowMs }) || isAccountCoolingDown(email, stats, { nowMs });
}

export function deriveImageAvailability(account, stats, nowMs = Date.now()) {
  const rec = stats?.accounts?.[resolveTargetSlot(account?.email)] || {};
  const estimatedRemaining = cleanQuota(rec.imageQuota);
  const observedRemaining = cleanQuota(rec.observedRemaining);
  const nextCheckAt = rec.limitedUntil || null;
  let state;
  if (rec.deactivated || rec.requiresAuthorization || accessTokenState(account?.accessToken, nowMs).state !== "unexpired_unverified") state = "needs_renew";
  else if (rec.exhausted && Date.parse(nextCheckAt) > nowMs) state = "limited";
  else if (Date.parse(rec.cooldownUntil) > nowMs) state = "cooldown";
  else if (rec.exhausted || estimatedRemaining === 0) state = "recheck";
  else if (estimatedRemaining > 0) state = "available";
  else if (rec.successCalls > 0) state = "available_unknown";
  else state = rec.quotaError ? "error" : "unchecked";
  return {
    state, canGenerate: state === "available" || state === "available_unknown",
    quotaOmitted: rec.quotaOmitted === true,
    observedRemaining, estimatedRemaining, lastConfirmedAt: rec.lastConfirmedAt || null,
    lastQuotaSuccessAt: rec.lastQuotaSuccessAt || null,
    nextCheckAt: state === "cooldown" ? rec.cooldownUntil : nextCheckAt,
    quotaResetAt: rec.restoreAt || null,
  };
}

export function imageCatalogView(account, stats, nowMs = Date.now()) {
  const { generation, evidence: { webImage } } = accountCapabilities(account);
  const rec = stats?.accounts?.[accountSlotTag(account.email)];
  const sameVersion = rec?.imageGeneration === generation;
  const legacyDenial = !rec?.imageGeneration && /^(forbidden|unauthorized)$/i.test(rec?.lastCallError || "");
  const rejected = webImage.status === "rejected" || (sameVersion && rec.imageRejected) || rec?.quotaRejected === true || legacyDenial;
  const verified = rejected ? [] : IMAGE_MODEL_IDS.filter(id => Object.hasOwn(webImage.models, id) ||
    (sameVersion && rec.imageModels.includes(id)));
  const canGenerate = stats ? deriveImageAvailability(account, stats, nowMs).canGenerate : true;
  const updatedAt = Date.parse(account.updatedAt) || 0;
  // Older counters have no model ID. lastUsedAt dates a success only when no failure could have set it.
  const legacySuccess = !rec?.imageGeneration && rec?.successCalls > 0 &&
    (!updatedAt || (!rec.failCalls && Date.parse(rec.lastUsedAt) >= updatedAt));
  const priorSuccess = verified.length > 0 || legacySuccess;
  const observedQuota = rec?.imageQuota > 0 && rec.observedRemaining > 0 && Date.parse(rec.lastConfirmedAt) >= updatedAt;
  const trial = stats && canGenerate && !rejected && (observedQuota || priorSuccess)
    ? IMAGE_MODEL_IDS.filter(id => !verified.includes(id)) : [];
  return { verified, trial, rejected, canGenerate };
}

export async function recordWebAuthorization(email, opts) {
  const tag = resolveTargetSlot(email);
  if (!tag) return;
  return updatePoolStats((stats) => {
    if (stats.accounts[tag]) {
      stats.accounts[tag].requiresAuthorization = false;
      stats.accounts[tag].deactivated = false;
      stats.accounts[tag].quotaError = null;
      stats.accounts[tag].cooldownUntil = null;
      stats.accounts[tag].consecutiveFails = 0;
    }
    return stats;
  }, opts);
}

export function summarizePoolStats(rows, stats, { nowMs = Date.now(), resolveId = null } = {}) {
  const safeStats = normalizeStats(stats);
  const accounts = [];
  let active = 0;
  let limited = 0;
  let unchecked = 0;
  let errored = 0;
  let needsRenew = 0;
  let checked = 0;
  let totalQuota = 0;

  for (const row of Array.isArray(rows) ? rows : []) {
    if (!row || typeof row.email !== "string" || !row.email.includes("@")) continue;
    const slotTag = accountSlotTag(row.email);
    const slotLabel = formatAccountSlotLabel(row.email);
    const tokenState = row.accessToken ? accessTokenState(row.accessToken, nowMs).state : "missing";
    const hasAccess = !!row.accessToken;
    const rec = safeStats.accounts[slotTag] || null;

    const availability = deriveImageAvailability(row, safeStats, nowMs);
    const imageQuota = availability.estimatedRemaining;
    const quotaError = rec?.quotaError || (typeof row.quotaError === "string" ? sanitizeStatsMessage(row.quotaError) : null);
    const quotaCheckedAt = rec?.quotaCheckedAt || cleanIso(row.quotaCheckedAt);
    const hasImageLimit = rec?.hasImageLimit ?? (typeof row.hasImageLimit === "boolean" ? row.hasImageLimit : null);
    const planType = rec?.planType || cleanPlanType(row.planType);
    const successCalls = rec ? rec.successCalls : cleanCount(row.successCalls);
    const failCalls = rec ? rec.failCalls : cleanCount(row.failCalls);
    const totalAccountCalls = successCalls + failCalls;
    const successRate = totalAccountCalls > 0 ? Math.round((successCalls / totalAccountCalls) * 100) : null;
    const recentOutcomes = rec?.recentOutcomes || [];
    const recentCalls = recentOutcomes.length;
    const recentSuccessRate = recentCalls > 0
      ? Math.round((recentOutcomes.filter((x) => x === 1).length / recentCalls) * 100)
      : null;
    const lastUsedAt = rec?.lastUsedAt || cleanIso(row.lastUsedAt);
    let tokenExpiresAt = null;
    let tokenExpiresInHours = null;
    if (typeof row.accessToken === "string") {
      const parts = row.accessToken.split(".");
      if (parts.length === 3 && parts[1]) {
        try {
          const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
          const exp = Number(payload?.exp);
          if (Number.isFinite(exp) && exp > 0) {
            const expMs = exp * 1000;
            tokenExpiresAt = new Date(expMs).toISOString();
            tokenExpiresInHours = Math.round((expMs - nowMs) / 3600000);
          }
        } catch {}
      }
    }

    const { state, canGenerate } = availability;
    const quotaStatus = canGenerate ? "available" : state === "recheck" ? "limited" : state === "cooldown" && rec?.quotaError ? "error" : state;
    if (canGenerate) {
      active++;
      totalQuota += imageQuota ?? 0;
    } else if (quotaStatus === "limited") limited++;
    else if (state === "needs_renew") needsRenew++;
    else if (state === "unchecked") unchecked++;
    else errored++;

    if (imageQuota !== null) checked++;

    accounts.push({
      ...(typeof resolveId === "function" ? { id: resolveId(row.email) } : {}),
      email: safeAccountName(row.email),
      slotLabel,
      slotTag,
      updatedAt: row.updatedAt || null,
      hasAccess,
      tokenState,
      tokenExpiresAt,
      tokenExpiresInHours,
      imageQuota,
      quotaStatus,
      hasImageLimit,
      planType,
      ...availability,
      quotaCheckedAt,
      quotaError,
      deactivated: rec?.deactivated === true,
      lastCallError: rec?.lastCallError || null,
      cooldownExpired: state === "recheck",
      successCalls,
      failCalls,
      successRate,
      recentCalls,
      recentSuccessRate,
      lastUsedAt,
    });
  }

  return {
    accounts,
    quotaStats: {
      total: accounts.length,
      active,
      limited,
      unchecked,
      errored,
      needsRenew,
      deactivated: accounts.filter((row) => row.deactivated).length,
      checked,
      totalQuota,
      unknown: accounts.length - checked,
      availableUnknown: accounts.filter((row) => row.state === "available_unknown").length,
      totalSuccess: safeStats.totals.successCalls,
      totalFail: safeStats.totals.failCalls,
      updatedAt: new Date(nowMs).toISOString(),
    },
  };
}

/**
 * Summarize recent image_call error codes and average latency from pool-events.jsonl.
 * All rows pass through publicPoolEvent so no emails, tokens, or URLs ever appear.
 */
export async function readErrorBreakdown({ eventsFile = undefined, limit = 1000 } = {}) {
  const file = eventsFile === false ? null : eventsFile !== undefined ? eventsFile : join(poolDir(), "pool-events.jsonl");
  const empty = { totalCalls: 0, successCalls: 0, failedCalls: 0, avgDurationMs: null, byCode: [] };
  if (!file) return empty;
  let raw;
  try { raw = await readFile(file, "utf8"); }
  catch { return empty; }
  const maxLines = Math.max(1, Math.min(5000, Math.trunc(Number(limit) || 1000)));
  const lines = raw.split("\n").filter((l) => l.trim()).slice(-maxLines);
  let totalCalls = 0;
  let successCalls = 0;
  let failedCalls = 0;
  let durationSum = 0;
  let durationCount = 0;
  const counts = new Map();

  for (const line of lines) {
    let ev;
    try { ev = publicPoolEvent(JSON.parse(line)); } catch { continue; }
    if (!ev || ev.event !== "image_call") continue;
    totalCalls++;
    if (typeof ev.durationMs === "number" && Number.isFinite(ev.durationMs) && ev.durationMs >= 0) {
      durationSum += ev.durationMs;
      durationCount++;
    }
    if (ev.ok === true) {
      successCalls++;
      continue;
    }
    failedCalls++;
    const status = typeof ev.status === "number" ? ev.status : null;
    const code = ev.code || (ev.rateLimited ? "rate_limited" : (status ? `http_${status}` : "unknown"));
    const key = `${code}|${status ?? ""}`;
    const prev = counts.get(key) || { code, status, count: 0 };
    prev.count++;
    counts.set(key, prev);
  }
  const byCode = [...counts.values()]
    .sort((a, b) => b.count - a.count)
    .slice(0, 8);
  return {
    totalCalls,
    successCalls,
    failedCalls,
    avgDurationMs: durationCount > 0 ? Math.round(durationSum / durationCount) : null,
    byCode,
  };
}
