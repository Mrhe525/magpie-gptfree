/**
 * Magpie GPTFree GUI backend.
 *
 * Page CSP forbids fetch(); the entry page navigates its own sandboxed
 * frame to this plugin-owned loopback service.  The service serves its
 * own UI and only accepts API calls bearing a one-page random capability.
 *
 * Magpie web tunnels this service under its per-page URL token. Desktop
 * Magpie uses 127.0.0.1; neither path uses plugins.json for secrets.
 */
import { inspectEnvironment } from "./diagnostics.mjs";
import { getTaskStore } from "./task-store.mjs";
import { serveTaskRoute } from "./task-routes.mjs";
import { createServer } from "node:http";
import { createHmac, randomBytes } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { basename, join, dirname } from "node:path";
import {
  parseAccounts, safeAccountName, validateProxyUrl, MAX_BYTES,
} from "./credentials.mjs";
import { accountCapabilities, forgetCapabilities } from "./pool-capabilities.mjs";
import { IMAGE_MODEL_IDS } from "./chatgpt-web-image.mjs";
import { WEB_TEXT_MODEL_SPECS } from "./chatgpt-web-text.mjs";
import { runBatch } from "./importer.mjs";
import { refreshPoolAccount, probeAccountImageQuota, invalidateRotationCache as resetRotationCache } from "./codex-pool.mjs";
import {
  createInMemoryStatsStore,
  defaultStatsFile,
  imageCatalogView,
  readDailyImageStats,
  readErrorBreakdown,
  readPoolStats,
  removeAccountStats,
  resetCallStats,
  recordWebAuthorization,
  sanitizeStatsMessage,
  summarizePoolStats,
} from "./pool-stats.mjs";
import { listPool, poolDir, removePool, upsertPool } from "./pool-vault.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { publicPoolEvent } from "./pool-event.mjs";
import { matchesRegistration, poolAuthType, registeredClient } from "./oauth-registration.mjs";
import { createWebOAuthFlow, openExternalUrl } from "./web-oauth.mjs";
import {
  ROTATION_STRATEGIES,
  defaultSettingsFile,
  mergeSettings,
  normalizeSettings,
  readSettings,
  resolveAccountProxy,
  togglePrioritySlot,
  validateAlertsSettingsInput,
  writeSettings,
} from "./pool-settings.mjs";
import {
  emptyProxyVault,
  isExtendedProxy,
  maskedProxyView,
  mergeProxyPatchWithVault,
  readProxyVault,
  resolveVaultAccountProxy,
  testProxyEndpoints,
  validateExtendedProxyConfig,
  writeProxyVault,
} from "./proxy-vault.mjs";
import { exportEncryptedBackup, parseEncryptedBackup } from "./pool-backup.mjs";
import { evaluateAndSendAlert, validateWebhookUrl } from "./pool-alerts.mjs";
import { getWorkerSchedulerStats } from "./chatgpt-web-image.mjs";
import { startQuotaSweep, recordEvent, hasDueRecoveryAccounts } from "./quota-sweep.mjs";

export function catalogDiagnostics(account, stats, nowMs) {
  const { evidence } = accountCapabilities(account);
  const aliases = { codex: [], webText: WEB_TEXT_MODEL_SPECS.map(({ id }) => id), webImage: IMAGE_MODEL_IDS };
  const channels = Object.fromEntries(Object.entries(evidence).map(([key, channel]) => [key, {
    status: channel.status,
    checkedAt: channel.checkedAt,
    verified: Object.keys(channel.models),
    unverified: channel.status === "rejected" ? [] : aliases[key].filter((id) => !Object.hasOwn(channel.models, id)),
    available: channel.available || [],
    requestable: channel.requestable || [],
  }]));
  const { verified, trial, rejected } = imageCatalogView(account, stats, nowMs);
  Object.assign(channels.webImage, {
    status: rejected ? "rejected" : verified.length ? "verified" : "pending",
    verified, trial,
    unverified: rejected ? [] : IMAGE_MODEL_IDS.filter(id => !verified.includes(id) && !trial.includes(id)),
  });
  return channels;
}

const STRATEGY_LABELS = {
  preferred: {
    name: "首选优先",
    detail: "保持不变：Magpie 里设为首选的账号永远第一个被尝试，其余按轮转跟随。",
  },
  roundRobin: {
    name: "均匀轮转",
    detail: "每次请求从不同账号开始，把并发和额度消耗摊到整个号池。",
  },
  quotaFirst: {
    name: "额度优先",
    detail: "剩余生图额度多的账号优先使用，额度耗尽的自动排到最后。",
  },
};

const LOG_LINE_LIMIT = 500;
function clampLogLimit(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return 100;
  return Math.min(Math.trunc(n), LOG_LINE_LIMIT);
}

export const GUI_PORT = 37986;
/**
 * The page capability used to live for one hour, in memory only, so every
 * Magpie plugin-host restart (Magpie reloads community plugins roughly hourly)
 * and every long-lived page turned into "GUI session expired". It now lives for
 * a day and is persisted 0600 next to the encrypted vault, so an open page keeps
 * working across a host restart. The token is only a CSRF capability: requests
 * must still come from Magpie's sandboxed frame (Origin: null) to this exact
 * loopback port, and losing the file merely costs one page reload.
 */
const SESSION_LIFETIME = 24 * 60 * 60 * 1000;
const SESSION_FILE = "gui-sessions.json";
const MAX_SESSIONS = 200;
const DRAFT_LIFETIME = 15 * 60 * 1000;
const MAX_POST_BYTES = MAX_BYTES + 8192;
const root = join(dirname(fileURLToPath(import.meta.url)), "../gui");

const now = () => Date.now();
function json(response, status, obj) {
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(obj));
}
function deny(response, status = 403, reason = "Access denied") {
  json(response, status, { error: reason });
}
function setHeaders(response, origin) {
  response.setHeader("Cache-Control", "no-store");
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
  if (origin === "null") {
    response.setHeader("Access-Control-Allow-Origin", "null");
    response.setHeader("Access-Control-Allow-Headers", "Content-Type, X-GPTFree-Session");
    response.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    response.setHeader("Access-Control-Allow-Private-Network", "true");
    response.setHeader("Vary", "Origin");
  }
}
async function bodyJSON(request, maxBytes = MAX_POST_BYTES) {
  if (Number(request.headers["content-length"] || 0) > maxBytes)
    throw Object.assign(new Error(maxBytes > MAX_POST_BYTES ? "备份文件超过 4 MiB" : "TXT 文件超过 1 MiB"), { status: 413 });
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > maxBytes)
      throw Object.assign(new Error(maxBytes > MAX_POST_BYTES ? "备份文件超过 4 MiB" : "TXT 文件超过 1 MiB"), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw Object.assign(new Error("请求 JSON 无效"), { status: 400 });
  }
}
function publicAccount(a, id, idx) {
  return {
    id, line: a.line ?? idx + 1,
    email: safeAccountName(a.email),
    format: a.kind || "standard",
    has2FA: !!a.totp,
    tokenState: a.kind === "access_token" ? a.tokenState : null,
  };
}
function previewOf(parsed) {
  return {
    count: parsed.accounts.length,
    duplicates: parsed.duplicates,
    errors: parsed.errors.slice(0, 100),
    rows: parsed.accounts.map((a, i) => publicAccount(a, "row-" + i, i)),
  };
}
function isProblematicAccount(a) {
  if (!a) return false;
  if (a.deactivated === true) return true;
  if (a.state === "needs_renew" || a.state === "error" || a.state === "cooldown") return true;
  if (a.tokenState && a.tokenState !== "unexpired_unverified") return true;
  if (typeof a.tokenExpiresInHours === "number" && a.tokenExpiresInHours <= 24) return true;
  if ((a.recentCalls || 0) >= 5 && typeof a.recentSuccessRate === "number") {
    if (a.recentSuccessRate < 60) return true;
    return false;
  }
  const totalCalls = (a.successCalls || 0) + (a.failCalls || 0);
  if (totalCalls >= 5 && typeof a.successRate === "number" && a.successRate < 60) return true;
  return false;
}
function csvCell(value) {
  let text = value == null ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  if (/[",\r\n]/.test(text)) return '"' + text.replace(/"/g, '""') + '"';
  return text;
}
function formatAccountsExport(accounts, { scope = "all", format = "csv" } = {}) {
  const filtered = (accounts || []).filter((a) => {
    if (scope === "active") return a.quotaStatus === "available";
    if (scope === "limited") return a.quotaStatus === "limited";
    if (scope === "problematic") return isProblematicAccount(a);
    if (scope === "deactivated") return a.deactivated === true;
    return true;
  });
  if (format === "txt") {
    const header = [
      `# GPT号池脱敏账号清单 (scope=${scope}, count=${filtered.length}, exportedAt=${new Date().toISOString()})`,
      "# slotTag\temail\tplan\tstate\ttokenExpiresInHours\timageQuota\tsuccess/fail\tsuccessRate%\terror",
    ];
    const lines = filtered.map((a) => [
      a.slotTag || "",
      a.email || "",
      a.planType || "unknown",
      a.deactivated ? "deactivated" : (a.state || "unknown"),
      a.tokenExpiresInHours != null ? `${a.tokenExpiresInHours}h` : "-",
      a.imageQuota != null ? String(a.imageQuota) : "-",
      `${a.successCalls || 0}/${a.failCalls || 0}`,
      a.successRate != null ? `${a.successRate}%` : "-",
      (a.quotaError || "").replace(/[\r\n\t]+/g, " "),
    ].join("\t"));
    return {
      contentType: "text/plain; charset=utf-8",
      ext: "txt",
      count: filtered.length,
      body: [...header, ...lines].join("\n") + "\n",
    };
  }
  const cols = [
    "slotTag", "email", "planType", "state", "tokenState", "tokenExpiresAt",
    "tokenExpiresInHours", "imageQuota", "successCalls", "failCalls",
    "successRate", "priority", "deactivated", "error",
  ];
  const rows = [cols.join(",")];
  for (const a of filtered) {
    rows.push([
      a.slotTag || "",
      a.email || "",
      a.planType || "",
      a.deactivated ? "deactivated" : (a.state || ""),
      a.tokenState || "",
      a.tokenExpiresAt || "",
      a.tokenExpiresInHours ?? "",
      a.imageQuota ?? "",
      a.successCalls || 0,
      a.failCalls || 0,
      a.successRate ?? "",
      a.priority ? "true" : "false",
      a.deactivated ? "true" : "false",
      a.quotaError || "",
    ].map(csvCell).join(","));
  }
  return {
    contentType: "text/csv; charset=utf-8",
    ext: "csv",
    count: filtered.length,
    body: "\uFEFF" + rows.join("\r\n") + "\r\n",
  };
}

export function createGuiService({
  diagnostics = network => inspectEnvironment({ network }),
  parse = parseAccounts, batch = runBatch,
  poolRead = listPool, poolWrite = upsertPool, poolRemove = removePool,
  refreshAccount = refreshPoolAccount,
  onPoolChange = null,
  statsFile, statsStore, runWorker,
  clock = now, port = GUI_PORT, bind = "127.0.0.1",
  taskStore = null,
  sessionFile = undefined,
  settingsFile = undefined,
  eventsFile = undefined,
  startSweep = startQuotaSweep,
  probeQuota = probeAccountImageQuota,
  recordPoolEvent = recordEvent,
  invalidateRotationCache = resetRotationCache,
  oauthStart = createWebOAuthFlow,
  openUrl = openExternalUrl,
  alertSender = evaluateAndSendAlert,
  proxyTester = testProxyEndpoints,
} = {}) {
  const sessions = new Map();
  // Persisting the capability keeps this page usable after Magpie restarts the
  // plugin host. Tests and embedders that inject their own stores stay
  // in-memory, so no file is written for them.
  const resolvedSessionFile = sessionFile === false ? null :
    sessionFile !== undefined ? sessionFile :
    (poolRead === listPool ? join(poolDir(), SESSION_FILE) : null);
  let sessionsLoaded = false;
  let savingSessions = Promise.resolve();
  let poolChange = onPoolChange;
  const accountIds = new Map();
  const idKey = randomBytes(32);
  let activeJob = null;
  let recentJob = null;
  let activeMaintJob = null;
  let recentMaintJob = null;
  let pendingDraft = null;

  async function runConcurrent(items, concurrency, signal, worker) {
    const cap = Math.max(1, Math.min(8, Math.trunc(Number(concurrency) || 5)));
    let cursor = 0;
    const workers = Array.from({ length: Math.min(cap, items.length) }, async () => {
      while (cursor < items.length) {
        if (signal?.aborted) break;
        const idx = cursor++;
        await worker(items[idx], idx);
      }
    });
    await Promise.all(workers);
  }

  async function removeInvalidAccount(row, id) {
    const slotTag = accountSlotTag(row.email);
    await poolRemove(row.email);
    forgetCapabilities(row.email);
    await removeAccountStats(row.email, resolvedStatsTarget).catch(() => {});
    const curSettings = await readSettingsForGui();
    if (curSettings.rotation.prioritySlots.includes(slotTag)) {
      await writeSettingsForGui(togglePrioritySlot(curSettings, slotTag, false)).catch(() => {});
      try { invalidateRotationCache?.(); } catch {}
    }
    accountIds.delete(id);
  }

  async function buildRefreshTargets(input) {
    const rows = await poolRead();
    const rowById = new Map();
    for (const r of rows) {
      const id = who(r.email);
      accountIds.set(id, r.email);
      rowById.set(id, r);
    }
    if (input?.all === true) return { targets: rows, snapBefore: null };
    if (input?.limitedOnly === true) {
      const snapBefore = await buildAccountsSnapshot();
      const targets = snapBefore.accounts
        .filter((a) => a.quotaStatus === "limited")
        .map((a) => rowById.get(a.id))
        .filter(Boolean);
      return { targets, snapBefore };
    }
    if (typeof input?.id === "string" && input.id) {
      const target = rowById.get(input.id);
      if (!target) return { error: { status: 404, message: "Account not found; refresh list" } };
      return { targets: [target], snapBefore: null };
    }
    return { error: { status: 400, message: "请指定要检测刷新的账号" } };
  }

  async function buildCleanupTargets(input) {
    const rows = await poolRead();
    const rowById = new Map();
    for (const r of rows) {
      const id = who(r.email);
      accountIds.set(id, r.email);
      rowById.set(id, r);
    }
    const snapBefore = await buildAccountsSnapshot();
    const suspicious = snapBefore.accounts
      .filter((a) => !a.canGenerate || a.deactivated === true || a.tokenState !== "unexpired_unverified")
      .map((a) => ({ acc: a, row: rowById.get(a.id) }))
      .filter((x) => x.row);
    const checkAll = input?.all === true || suspicious.length === 0;
    const targets = checkAll
      ? snapBefore.accounts.map((a) => ({ acc: a, row: rowById.get(a.id) })).filter((x) => x.row)
      : suspicious;
    return { targets, scope: checkAll ? "all" : "problematic", snapBefore };
  }

  async function executeRefreshBatch({ targets, proxy, quotaOnly, forceRenew, signal, concurrency = 5, onItem = null }) {
    const [settings, proxyVault] = await Promise.all([readSettingsForGui(), readProxyVaultForGui()]);
    const results = new Array(targets.length);
    let valid = 0, renewed = 0, failed = 0, quotaChecked = 0, quotaFailed = 0;
    await runConcurrent(targets, concurrency, signal, async (row, idx) => {
      const effectiveProxy = proxy || resolveVaultAccountProxy(proxyVault, settings, row.email, "") || resolveAccountProxy(settings, row.email, "");
      const refreshOpts = {
        proxy: effectiveProxy,
        forceRenew,
        ...(signal ? { signal } : {}),
      };
      if (refreshAccount === refreshPoolAccount) {
        refreshOpts.includeQuota = true;
        refreshOpts.quotaOnly = quotaOnly;
        if (resolvedStatsTarget.statsStore) refreshOpts.statsStore = resolvedStatsTarget.statsStore;
        if (resolvedStatsTarget.statsFile !== undefined) refreshOpts.statsFile = resolvedStatsTarget.statsFile;
        if (runWorker) refreshOpts.runWorker = runWorker;
      }
      let outcome;
      try {
        outcome = await refreshAccount(row, refreshOpts);
      } catch (err) {
        if (signal?.aborted) return;
        outcome = { ok: false, status: "failed", renewed: false, reason: sanitizeStatsMessage(err?.message || "检测失败") };
      }
      if (signal?.aborted) return;
      if (outcome?.status === "valid") valid++;
      else if (outcome?.status === "renewed") renewed++;
      else failed++;
      if (outcome?.quotaOk === true) quotaChecked++;
      else if (outcome?.quotaOk === false) quotaFailed++;
      const item = {
        id: who(row.email),
        email: safeAccountName(row.email),
        ok: outcome?.ok === true,
        status: outcome?.status || "failed",
        renewed: outcome?.renewed === true,
        deactivated: outcome?.deactivated === true,
        tokenState: outcome?.tokenState || null,
        reason: outcome?.reason ? String(outcome.reason).slice(0, 180) : "",
        ...(outcome?.quotaOk !== undefined ? { quotaOk: outcome.quotaOk === true } : {}),
        ...(outcome?.imageQuota !== undefined ? { imageQuota: outcome.imageQuota } : {}),
        ...(outcome?.quotaResetAt !== undefined ? { quotaResetAt: outcome.quotaResetAt } : {}),
        ...(outcome?.planType !== undefined ? { planType: outcome.planType } : {}),
        ...(outcome?.quotaError ? { quotaError: sanitizeStatsMessage(outcome.quotaError) } : {}),
      };
      results[idx] = item;
      onItem?.(item, { valid, renewed, failed, quotaChecked, quotaFailed });
    });
    const compactResults = results.filter(Boolean);
    let providerConnected = null;
    if ((renewed > 0 || (valid > 0 && !quotaOnly)) && poolChange) {
      try {
        const sync = await poolChange();
        providerConnected = sync?.connected === true;
      } catch {
        providerConnected = null;
      }
    }
    return { results: compactResults, valid, renewed, failed, quotaChecked, quotaFailed, providerConnected };
  }

  async function executeCleanupBatch({ targets, proxy, dryRun, signal, concurrency = 5, onItem = null }) {
    const [settings, proxyVault] = await Promise.all([readSettingsForGui(), readProxyVaultForGui()]);
    let checked = 0, removed = 0, recovered = 0, kept = 0;
    const removedAccounts = [];
    const keptAccounts = [];
    await runConcurrent(targets, concurrency, signal, async ({ acc, row }) => {
      const effectiveProxy = proxy || resolveVaultAccountProxy(proxyVault, settings, row.email, "") || resolveAccountProxy(settings, row.email, "");
      const refreshOpts = {
        proxy: effectiveProxy,
        forceRenew: false,
        ...(signal ? { signal } : {}),
      };
      if (refreshAccount === refreshPoolAccount) {
        refreshOpts.includeQuota = false;
        refreshOpts.quotaOnly = false;
        if (resolvedStatsTarget.statsStore) refreshOpts.statsStore = resolvedStatsTarget.statsStore;
        if (resolvedStatsTarget.statsFile !== undefined) refreshOpts.statsFile = resolvedStatsTarget.statsFile;
        if (runWorker) refreshOpts.runWorker = runWorker;
      }
      let outcome;
      try {
        outcome = await refreshAccount(row, refreshOpts);
      } catch (err) {
        if (signal?.aborted) return;
        outcome = { ok: false, status: "failed", renewed: false, reason: sanitizeStatsMessage(err?.message || "检测失败") };
      }
      if (signal?.aborted) return;
      checked++;
      const reason = outcome?.reason ? String(outcome.reason).slice(0, 180) : "";
      const confirmedDeactivated = outcome?.ok !== true && (
        outcome?.deactivated === true ||
        /account_deactivated|deleted or deactivated|已被.*封禁|已停用/i.test(reason)
      );
      let action = "kept";
      if (confirmedDeactivated) {
        if (!dryRun) await removeInvalidAccount(row, acc.id);
        removed++;
        action = "removed";
        removedAccounts.push({
          id: acc.id,
          email: safeAccountName(row.email),
          reason: reason || "账号已被 OpenAI 封禁/停用（account_deactivated）",
        });
      } else if (outcome?.ok === true) {
        if (!acc.canGenerate || outcome.status === "renewed") {
          recovered++;
          action = "recovered";
        } else {
          kept++;
        }
      } else {
        kept++;
        keptAccounts.push({
          id: acc.id,
          email: safeAccountName(row.email),
          reason: reason || "检测未通过（非封号错误，已保留）",
        });
      }
      onItem?.({ id: acc.id, email: safeAccountName(row.email), action, reason }, { checked, removed, recovered, kept });
    });
    let providerConnected = null;
    if (!dryRun && (removed > 0 || recovered > 0) && poolChange) {
      try {
        const sync = await poolChange();
        providerConnected = sync?.connected === true;
      } catch {
        providerConnected = null;
      }
    }
    return { checked, removed, recovered, kept, removedAccounts, keptAccounts, providerConnected };
  }
  const resolvedStatsTarget = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (poolRead === listPool
      ? { statsFile: defaultStatsFile() }
      : { statsStore: createInMemoryStatsStore() });
  async function buildAccountsSnapshot() {
    const rows = await poolRead();
    const stats = await readPoolStats(resolvedStatsTarget);
    const settings = await readSettingsForGui();
    const prioritySet = new Set(settings.rotation.prioritySlots || []);
    const rowByTag = new Map();
    accountIds.clear();
    for (const a of rows) {
      if (typeof a?.email === "string") {
        accountIds.set(who(a.email), a.email);
        rowByTag.set(accountSlotTag(a.email), a);
      }
    }
    const { accounts: rawAccounts, quotaStats } = summarizePoolStats(rows, stats, {
      nowMs: clock(),
      resolveId: who,
    });
    let registration;
    try { registration = registeredClient(); } catch {}
    const mapped = rawAccounts.map((a) => {
      const raw = rowByTag.get(a.slotTag);
      const authType = poolAuthType(raw);
      const requiresAuthorization = authType === "oauth" && a.tokenState !== "unexpired_unverified" &&
        !(raw?.refreshToken && matchesRegistration(raw, registration));
      return {
        ...a,
        channels: raw && catalogDiagnostics(raw, stats, clock()),
        priority: prioritySet.has(a.slotTag),
        authType, requiresAuthorization,
      };
    });
    // Priority accounts automatically sort to the top of the pool list,
    // preserving relative order within priority and non-priority groups.
    const accounts = [
      ...mapped.filter((a) => a.priority),
      ...mapped.filter((a) => !a.priority),
    ];
    let valid = 0;
    let needsRenew = 0;
    let priorityCount = 0;
    for (const a of accounts) {
      if (a.tokenState === "unexpired_unverified") valid++;
      else needsRenew++;
      if (a.priority) priorityCount++;
    }
    return {
      total: accounts.length,
      priorityCount,
      sweepRunning: Boolean(sweepController?.isRunning?.()),
      summary: { total: accounts.length, valid, needsRenew },
      quotaStats,
      accounts,
    };
  }
  /**
   * Reload the page capabilities written by a previous host process. Only the
   * opaque token and its expiry are stored: no draft, job, account or secret.
   * A missing/corrupt file is not an error; the page just opens a new session.
   */
  async function loadSessions() {
    if (sessionsLoaded || !resolvedSessionFile) {
      sessionsLoaded = true;
      return;
    }
    sessionsLoaded = true;
    let parsed;
    try { parsed = JSON.parse(await readFile(resolvedSessionFile, "utf8")); }
    catch { return; }
    const entries = Array.isArray(parsed?.sessions) ? parsed.sessions : [];
    const t = clock();
    for (const entry of entries) {
      const id = typeof entry?.id === "string" && /^[0-9a-f]{64}$/.test(entry.id) ? entry.id : "";
      const expires = Number(entry?.expires);
      if (!id || !Number.isFinite(expires) || expires <= t || sessions.has(id)) continue;
      sessions.set(id, { expires, draft: null, job: null });
    }
  }
  function persistSessions() {
    if (!resolvedSessionFile) return Promise.resolve();
    // Serialize writes: several requests may open or refresh a session at once.
    const snapshot = JSON.stringify({
      version: 1,
      sessions: [...sessions.entries()]
        .map(([id, s]) => ({ id, expires: s.expires }))
        .sort((a, b) => b.expires - a.expires)
        .slice(0, MAX_SESSIONS),
    }, null, 2);
    const write = async () => {
      const tmp = `${resolvedSessionFile}.${randomBytes(6).toString("hex")}.tmp`;
      try {
        await mkdir(join(resolvedSessionFile, ".."), { recursive: true, mode: 0o700 });
        await writeFile(tmp, snapshot, { mode: 0o600, flag: "wx" });
        await rename(tmp, resolvedSessionFile);
      } catch {
        // An unwritable home only loses cross-restart continuity, never access.
      } finally {
        await rm(tmp, { force: true }).catch(() => {});
      }
    };
    savingSessions = savingSessions.then(write, write);
    return savingSessions;
  }
  function prune() {
    const t = clock();
    if (pendingDraft && pendingDraft.expires <= t) pendingDraft = null;
    let dropped = false;
    for (const [id, s] of sessions) {
      if (s.expires < t) {
        s.job?.controller?.abort();
        sessions.delete(id);
        dropped = true;
      } else if (s.draft && s.draft.expires < t) {
        s.draft = null;
      }
    }
    if (dropped) void persistSessions();
  }
  function stagePendingDraft(source, { filename = "accounts.txt", parsed = null } = {}) {
    let summary = parsed;
    if (!summary) {
      try { summary = parse(source); } catch { summary = { accounts: [], errors: [] }; }
    }
    pendingDraft = {
      source,
      filename: String(filename || "accounts.txt").slice(0, 120),
      validCount: summary?.accounts?.length || 0,
      errorCount: summary?.errors?.length || 0,
      expires: clock() + DRAFT_LIFETIME,
    };
    return pendingDraft;
  }
  function who(email) {
    return createHmac("sha256", idKey).update(email).digest("hex").slice(0, 32);
  }

  // --- settings / sweep / logs -------------------------------------------
  const resolvedSettingsFile = settingsFile === false ? null :
    settingsFile !== undefined ? settingsFile :
    (poolRead === listPool ? defaultSettingsFile() : false);
  const resolvedProxyRoot = typeof resolvedSettingsFile === "string" && resolvedSettingsFile
    ? dirname(resolvedSettingsFile)
    : null;
  let memorySettings = null;
  let memoryProxyVault = emptyProxyVault();
  const resolvedEventsFile = eventsFile === false ? null :
    eventsFile !== undefined ? eventsFile :
    (poolRead === listPool ? join(poolDir(), "pool-events.jsonl") : false);

  async function readSettingsForGui() {
    if (!resolvedSettingsFile) {
      return normalizeSettings(memorySettings || await readSettings({ file: false }));
    }
    return normalizeSettings(await readSettings({ file: resolvedSettingsFile }));
  }
  async function writeSettingsForGui(next) {
    if (!resolvedSettingsFile) {
      memorySettings = normalizeSettings(next);
      return memorySettings;
    }
    return writeSettings(next, { file: resolvedSettingsFile });
  }
  async function readProxyVaultForGui() {
    if (!resolvedProxyRoot) return memoryProxyVault;
    return readProxyVault({ root: resolvedProxyRoot });
  }
  async function writeProxyVaultForGui(next) {
    if (!resolvedProxyRoot) {
      memoryProxyVault = next;
      return next;
    }
    return writeProxyVault(next, { root: resolvedProxyRoot });
  }

  let sweepController = null;
  let activeOAuth = null;
  function cancelActiveOAuth() {
    if (!activeOAuth) return;
    try { activeOAuth.cancel(); } catch {}
    activeOAuth = null;
  }
  function sweepStatus() {
    return {
      running: Boolean(sweepController?.isRunning?.()),
      scheduled: Boolean(sweepController),
      scheduler: getWorkerSchedulerStats(),
    };
  }

  /** Tail of the JSONL event log, newest last. Never throws. */
  async function readEventLog(limit) {
    if (!resolvedEventsFile) return [];
    let raw;
    try { raw = await readFile(resolvedEventsFile, "utf8"); }
    catch { return []; }
    return raw.split("\n")
      .filter((line) => line.trim())
      .slice(-limit)
      .map((line) => {
        try { return publicPoolEvent(JSON.parse(line)); } catch { return null; }
      })
      .filter(Boolean);
  }

  let recoveryWatcher = null;
  function startSweeper() {
    if (!startSweep) return;
    sweepController = startQuotaSweep({
      readSettings: readSettingsForGui,
      readProxyConfig: readProxyVaultForGui,
      poolRead,
      probe: probeQuota,
      ...(probeQuota === probeAccountImageQuota || refreshAccount !== refreshPoolAccount ? { renew: refreshAccount } : {}),
      onRenewed: () => poolChange?.().catch(() => {}),
      record: (entry) => recordPoolEvent(entry, { file: resolvedEventsFile }),
      statsTarget: resolvedStatsTarget,
      isBusy: () => activeJob?.state === "running" || activeMaintJob?.state === "running",
    });
    if (!recoveryWatcher) {
      recoveryWatcher = setInterval(async () => {
        if (!sweepController || sweepController.isRunning?.() || activeJob?.state === "running" || activeMaintJob?.state === "running") return;
        try {
          const [rows, stats] = await Promise.all([
            poolRead(),
            readPoolStats(resolvedStatsTarget),
          ]);
          if (hasDueRecoveryAccounts(rows, stats)) {
            await sweepController.runRecovery?.();
          }
        } catch {}
      }, 30_000);
      recoveryWatcher?.unref?.();
    }
  }
  function stopSweeper() {
    if (recoveryWatcher) {
      clearInterval(recoveryWatcher);
      recoveryWatcher = null;
    }
    sweepController?.stop?.();
    sweepController = null;
  }

  function openSession() {
    prune();
    const id = randomBytes(32).toString("hex");
    const s = { expires: clock() + SESSION_LIFETIME, draft: null, job: null };
    sessions.set(id, s);
    void persistSessions();
    return id;
  }
  function session(request) {
    const id = request.headers["x-gptfree-session"];
    if (typeof id !== "string" || id.length !== 64) return null;
    const s = sessions.get(id);
    if (!s || s.expires <= clock()) return null;
    s.expires = clock() + SESSION_LIFETIME;
    return s;
  }
  const server = createServer(async (req, res) => {
    const origin = req.headers.origin;
    setHeaders(res, origin);
    // The import GUI only lives in Magpie's sandboxed plugin frame.
    // Its requests have Origin: null; never trust a regular website.
    const local = "http://127.0.0.1:" + server.address()?.port;
    const allowedOrigin = !origin || origin === "null";
    if (req.headers.host !== new URL(local).host) return deny(res, 403, "Invalid local service host");
    const uri = new URL(req.url || "/", local);
    const route = uri.pathname;
    if (req.method === "OPTIONS") {
      if (!allowedOrigin) return deny(res);
      res.writeHead(204); res.end(); return;
    }
    if (!allowedOrigin) return deny(res);
    if (route === "/ui" && req.method === "GET") {
      // Never expose a provider-login ticket URL: native Providers uses
      // the OS file picker instead of navigating to a browser.
      if (uri.searchParams.has("ticket"))
        return deny(res, 410, "浏览器导入入口已废弃，请在 Magpie 内选择文件");
      const id = openSession();
      const source = await readFile(join(root, "dashboard.html"), "utf8");
      const html = source.replace("__GPTFREE_SESSION__", id)
        .replace("__GPTFREE_ENTRY_MODE__", "sidebar");
      // A sandboxed page has an opaque origin. Safari/WebKit does not
      // reliably resolve 'self' from one, so explicitly name the loopback
      // server as well. Magpie web expands 'self' to its protected page
      // service proxy URL in its own response policy.
      const local = "http://127.0.0.1:" + server.address().port;
      res.setHeader("Content-Security-Policy",
        "default-src 'none'; script-src 'self' " + local + "; " +
        "style-src 'self' " + local + " 'unsafe-inline'; " +
        "connect-src 'self' " + local + "; img-src 'self' " + local + " data: blob:; " +
        "font-src 'self' " + local + "; base-uri 'none'; object-src 'none'; form-action 'none'");
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
      return;
    }
    if (["/assets/app.js", "/assets/style.css", "/assets/diagnostics.js"].includes(route)) {
      if (req.method !== "GET") return deny(res, 405, "Method not allowed");
      const file = basename(route);
      res.writeHead(200, {
        "Content-Type": file.endsWith(".js") ?
          "text/javascript; charset=utf-8" : "text/css; charset=utf-8",
      });
      res.end(await readFile(join(root, file)));
      return;
    }
    if (!route.startsWith("/api/")) return deny(res, 404, "Not found");
    await loadSessions();
    const s = session(req);
    // A page open across a plugin-host restart resumes with a fresh session
    // instead of dead-ending on an error banner for the rest of the hour.
    if (!s) return deny(res, 403, "GUI session expired; reopen the plugin page");
    if (req.method === "POST" &&
        (!req.headers["content-type"]?.startsWith("application/json") ||
         origin !== "null"))
      return deny(res, 403, "Secure GUI request required");
    try {
      if (route === "/api/diagnostics" && req.method === "POST") {
        const options = await bodyJSON(req);
        return json(res, 200, await diagnostics(options?.network === true));
      }
      if (route === "/api/tasks" || route.startsWith("/api/tasks/"))
        return await serveTaskRoute(req, res, route, taskStore ?? getTaskStore());
      if (route === "/api/draft" && req.method === "GET") {
        prune();
        if (!pendingDraft || pendingDraft.expires <= clock()) {
          pendingDraft = null;
          return json(res, 200, { hasDraft: false });
        }
        const draft = pendingDraft;
        pendingDraft = null;
        return json(res, 200, {
          hasDraft: true,
          filename: draft.filename,
          text: draft.source,
          validCount: draft.validCount,
          errorCount: draft.errorCount,
        });
      }
      if (route === "/api/sync" && req.method === "POST") {
        if (!poolChange) return json(res, 200, { synced: false, connected: false, count: 0 });
        const updated = await poolChange();
        return json(res, 200, {
          synced: true,
          connected: updated?.connected === true,
          count: Number(updated?.count || 0),
        });
      }
      if (route === "/api/preview" && req.method === "POST") {
        if (activeJob?.state === "running") return deny(res, 409, "An import is in progress");
        const data = await bodyJSON(req);
        if (typeof data?.text !== "string") return deny(res, 400, "Choose a TXT file");
        const parsed = parse(data.text);
        const summary = previewOf(parsed);
        s.draft = {
          source: data.text,
          expires: clock() + DRAFT_LIFETIME,
          count: parsed.accounts.length,
          invalid: parsed.errors.length,
        };
        s.job = null;
        return json(res, 200, { ...summary, expiresIn: DRAFT_LIFETIME / 1000 });
      }
      if (route === "/api/start" && req.method === "POST") {
        const data = await bodyJSON(req);
        if (!s.draft || s.draft.expires <= clock())
          return deny(res, 410, "Preview expired: select TXT again");
        const skipInvalid = data?.skipInvalid === true;
        if (!s.draft.count || (s.draft.invalid > 0 && !skipInvalid))
          return deny(res, 422, "Fix TXT validation errors before importing");
        if (data?.consent !== true) return deny(res, 403, "Account ownership confirmation required");
        if ((data?.mode ?? "pool") !== "pool")
          return deny(res, 400, "已移除 Codex CLI 导入模式，请使用 GPT号池");
        const proxyCheck = validateProxyUrl(data?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        if (activeJob?.state === "running") return deny(res, 409, "Another import is running");
        const draft = s.draft;
        s.draft = null;
        pendingDraft = null;
        const controller = new AbortController();
        const job = {
          id: randomBytes(16).toString("hex"),
          state: "running", mode: "pool", started: clock(),
          total: draft.count, done: 0, added: 0, reused: 0,
          failed: 0, events: [], eventSeq: 0, controller, result: null,
          providerConnected: null, providerCount: null,
        };
        activeJob = job;
        recentJob = job;
        s.job = job;
        // Respond immediately. Account OAuth and browser work asynchronously.
        queueMicrotask(async () => {
          let syncChain = Promise.resolve();
          try {
            const [settings, proxyVault] = await Promise.all([readSettingsForGui(), readProxyVaultForGui()]);
            const resolveBatchProxy = (acc) =>
              resolveVaultAccountProxy(proxyVault, settings, acc?.email, proxyCheck.proxy)
              || resolveAccountProxy(settings, acc?.email, proxyCheck.proxy);
            const answer = await batch({
              file: "gui-upload",
              read: async () => draft.source,
              mode: job.mode,
              consent: true,
              skipInvalid,
              proxy: proxyCheck.proxy,
              resolveProxy: resolveBatchProxy,
              concurrency: 3,
              signal: controller.signal,
              ...(statsStore !== undefined ? { statsStore: resolvedStatsTarget.statsStore } : {}),
              ...(statsFile !== undefined ? { statsFile: resolvedStatsTarget.statsFile } : {}),
              onProgress: (event) => {
                if (job.state !== "running" || controller.signal.aborted) return;
                if (["added", "token_reused", "failed"].includes(event.state)) job.done++;
                if (event.state === "added" || event.state === "token_reused") {
                  job.added++;
                  if (draft.count > 1 && job.added > 1 && poolChange) {
                    syncChain = syncChain.then(() => poolChange()).catch(() => {});
                  }
                }
                if (event.state === "token_reused") job.reused++;
                if (event.state === "failed") job.failed++;
                job.events.push({ ...event, seq: ++job.eventSeq, at: clock() });
                if (job.events.length > 250) job.events.shift();
              },
            });
            await syncChain;
            job.result = {
              total: answer.total,
              added: answer.added, reused: answer.reused,
              failed: answer.failed?.length || 0,
              duplicates: answer.duplicates || 0,
              invalid: answer.invalid?.length || 0,
            };
            job.added = answer.added;
            job.reused = answer.reused;
            job.failed = answer.failed?.length || 0;
            // Successful pool imports must automatically connect all pooled
            // accounts in Magpie Providers.
            if (job.mode === "pool" && answer.added > 0 && poolChange) {
              try {
                const updated = await poolChange();
                job.providerConnected = updated?.connected === true;
                job.providerCount = Number(updated?.count ?? answer.added);
                if (!job.providerConnected)
                  job.message = "账号已导入，但 Magpie 本地号池暂未连接，请检查本地存储状态";
              } catch {
                job.providerConnected = false;
                job.message = "账号已入池，但 Magpie Provider 状态同步失败；请重新打开插件查看";
              }
            }
            job.state = controller.signal.aborted ? "canceled" : "completed";
          } catch {
            await syncChain;
            if (job.added > 0 && poolChange) {
              try {
                const partial = await poolChange();
                job.providerConnected = partial?.connected === true;
                job.providerCount = Number(partial?.count ?? job.added);
              } catch {}
            }
            job.state = controller.signal.aborted ? "canceled" : "error";
            job.message = controller.signal.aborted ?
              "导入已取消" : "导入进程遇到错误；请检查本机 Magpie 与网络/代理配置";
          } finally {
            if (activeJob === job) activeJob = null;
          }
        });
        return json(res, 202, { jobId: job.id, state: "running" });
      }
      if (route === "/api/status" && req.method === "GET") {
        // A new Magpie page session can resume the currently running job.
        // No secrets are in progress events, and the endpoint still requires
        // the page's random capability.
        if (!s.job && activeJob?.state === "running") s.job = activeJob;
        else if (!s.job && recentJob && clock() - recentJob.started < 30 * 60 * 1000)
          s.job = recentJob;
        const job = s.job;
        if (!job) return json(res, 200, { state: "idle" });
        return json(res, 200, {
          id: job.id, state: job.state, mode: job.mode,
          total: job.total, done: job.done, added: job.added,
          reused: job.reused, failed: job.failed,
          result: job.result, message: job.message || "",
          providerConnected: job.providerConnected, providerCount: job.providerCount ?? null,
          events: job.events,
        });
      }
      if (route === "/api/cancel" && req.method === "POST") {
        if (s.job?.state !== "running") return deny(res, 409, "No import in progress");
        s.job.controller.abort();
        return json(res, 200, { cancelRequested: true });
      }
      if (route === "/api/accounts" && req.method === "GET") {
        return json(res, 200, await buildAccountsSnapshot());
      }
      if (route === "/api/accounts/export" && req.method === "GET") {
        const rawScope = (uri.searchParams.get("scope") || "all").trim().toLowerCase();
        const scope = ["all", "active", "limited", "problematic", "deactivated"].includes(rawScope) ? rawScope : "all";
        const rawFmt = (uri.searchParams.get("format") || "csv").trim().toLowerCase();
        const format = rawFmt === "txt" ? "txt" : "csv";
        const snap = await buildAccountsSnapshot();
        const out = formatAccountsExport(snap.accounts, { scope, format });
        const stamp = new Date(clock()).toISOString().slice(0, 10);
        res.writeHead(200, {
          "Content-Type": out.contentType,
          "Content-Disposition": `attachment; filename="gpt-pool-${scope}-${stamp}.${out.ext}"`,
          "X-Export-Count": String(out.count),
        });
        res.end(out.body);
        return;
      }
      if (route === "/api/stats/daily" && req.method === "GET") {
        const days = uri.searchParams.get("days") ?? "14";
        if (!["7", "14", "30"].includes(days)) return deny(res, 400, "请选择最近 7、14 或 30 天");
        return json(res, 200, await readDailyImageStats({
          ...resolvedStatsTarget, eventsFile: resolvedEventsFile, days: Number(days), nowMs: clock(),
        }));
      }
      if (route === "/api/stats" && req.method === "GET") {
        const [snap, errorBreakdown] = await Promise.all([
          buildAccountsSnapshot(),
          readErrorBreakdown({ eventsFile: resolvedEventsFile }),
        ]);
        return json(res, 200, {
          total: snap.total,
          summary: snap.quotaStats,
          quotaStats: snap.quotaStats,
          accounts: snap.accounts,
          errorBreakdown,
          sweepRunning: snap.sweepRunning === true,
        });
      }
      if (route === "/api/stats/reset" && req.method === "POST") {
        const input = await bodyJSON(req);
        if (input?.all === true) {
          await resetCallStats({ all: true }, resolvedStatsTarget);
        } else if (typeof input?.id === "string" && input.id) {
          const email = accountIds.get(input.id);
          if (!email) return deny(res, 404, "Account not found; refresh list");
          await resetCallStats({ email }, resolvedStatsTarget);
        } else {
          return deny(res, 400, "请指定 all: true 或具体账号 id");
        }
        const snap = await buildAccountsSnapshot();
        return json(res, 200, {
          ok: true,
          quotaStats: snap.quotaStats,
          accounts: snap.accounts,
        });
      }
      if (route === "/api/accounts/refresh" && req.method === "POST") {
        if (activeJob?.state === "running")
          return deny(res, 409, "批量导入正在运行，请等待完成后再检测刷新");
        if (activeMaintJob?.state === "running")
          return deny(res, 409, "后台检测任务正在运行，请等待完成或先停止任务");
        const input = await bodyJSON(req);
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const built = await buildRefreshTargets(input);
        if (built.error) return deny(res, built.error.status, built.error.message);
        if (input?.limitedOnly === true && !built.targets.length) {
          return json(res, 200, {
            total: 0, valid: 0, renewed: 0, failed: 0,
            quotaChecked: 0, quotaFailed: 0, providerConnected: null,
            quotaStats: built.snapBefore.quotaStats,
            accounts: built.snapBefore.accounts,
            results: [],
          });
        }
        const batchRes = await executeRefreshBatch({
          targets: built.targets,
          proxy: proxyCheck.proxy,
          quotaOnly: input?.quotaOnly === true,
          forceRenew: input?.force === true,
        });
        const snap = await buildAccountsSnapshot();
        return json(res, 200, {
          total: batchRes.results.length,
          valid: batchRes.valid,
          renewed: batchRes.renewed,
          failed: batchRes.failed,
          quotaChecked: batchRes.quotaChecked,
          quotaFailed: batchRes.quotaFailed,
          providerConnected: batchRes.providerConnected,
          quotaStats: snap.quotaStats,
          accounts: snap.accounts,
          results: batchRes.results,
        });
      }
      if (route === "/api/accounts/refresh/start" && req.method === "POST") {
        if (activeJob?.state === "running")
          return deny(res, 409, "批量导入正在运行，请等待完成后再检测刷新");
        if (activeMaintJob?.state === "running")
          return deny(res, 409, "已有后台检测任务在运行中，请稍候或先停止");
        const input = await bodyJSON(req);
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const built = await buildRefreshTargets(input);
        if (built.error) return deny(res, built.error.status, built.error.message);
        const quotaOnly = input?.quotaOnly === true;
        const limitedOnly = input?.limitedOnly === true;
        const controller = new AbortController();
        const job = {
          id: randomBytes(16).toString("hex"),
          mode: "refresh",
          quotaOnly,
          limitedOnly,
          state: built.targets.length ? "running" : "completed",
          started: clock(),
          finished: built.targets.length ? null : clock(),
          total: built.targets.length,
          done: 0, valid: 0, renewed: 0, failed: 0,
          quotaChecked: 0, quotaFailed: 0,
          removed: 0, recovered: 0, kept: 0,
          events: [], results: [],
          providerConnected: null,
          quotaStats: built.snapBefore?.quotaStats || null,
          accounts: built.snapBefore?.accounts || null,
          message: built.targets.length ? "" : (limitedOnly ? "当前没有限流账号需要检测" : "号池暂无账号"),
          controller,
        };
        recentMaintJob = job;
        if (!built.targets.length) {
          return json(res, 200, { jobId: job.id, state: "completed", mode: job.mode, total: 0 });
        }
        activeMaintJob = job;
        queueMicrotask(async () => {
          try {
            const batchRes = await executeRefreshBatch({
              targets: built.targets,
              proxy: proxyCheck.proxy,
              quotaOnly,
              forceRenew: input?.force === true,
              signal: controller.signal,
              concurrency: 5,
              onItem: (item, counters) => {
                job.done++;
                job.valid = counters.valid;
                job.renewed = counters.renewed;
                job.failed = counters.failed;
                job.quotaChecked = counters.quotaChecked;
                job.quotaFailed = counters.quotaFailed;
                job.events.push({
                  id: item.id,
                  email: item.email,
                  status: item.status,
                  quotaOk: item.quotaOk,
                  imageQuota: item.imageQuota,
                  reason: item.quotaError || item.reason || "",
                  at: clock(),
                });
                if (job.events.length > 100) job.events.shift();
              },
            });
            job.results = batchRes.results;
            job.providerConnected = batchRes.providerConnected;
            const snap = await buildAccountsSnapshot();
            job.quotaStats = snap.quotaStats;
            job.accounts = snap.accounts;
            job.state = controller.signal.aborted ? "canceled" : "completed";
            job.finished = clock();
          } catch (err) {
            job.state = controller.signal.aborted ? "canceled" : "error";
            job.message = controller.signal.aborted ? "检测任务已取消" : sanitizeStatsMessage(err?.message || "后台检测失败");
            job.finished = clock();
          } finally {
            if (activeMaintJob === job) activeMaintJob = null;
          }
        });
        return json(res, 202, { jobId: job.id, state: "running", mode: job.mode, total: job.total });
      }
      if (route === "/api/accounts/cleanup-invalid" && req.method === "POST") {
        if (activeJob?.state === "running")
          return deny(res, 409, "批量导入正在运行，请等待完成后再清理失效号");
        if (activeMaintJob?.state === "running")
          return deny(res, 409, "后台检测任务正在运行，请等待完成或先停止任务");
        const input = await bodyJSON(req);
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const built = await buildCleanupTargets(input);
        const dryRun = input?.dryRun === true;
        const batchRes = await executeCleanupBatch({
          targets: built.targets,
          proxy: proxyCheck.proxy,
          dryRun,
        });
        const snapAfter = await buildAccountsSnapshot();
        return json(res, 200, {
          ok: true,
          scope: built.scope,
          dryRun,
          checked: batchRes.checked,
          removed: batchRes.removed,
          recovered: batchRes.recovered,
          kept: batchRes.kept,
          removedAccounts: batchRes.removedAccounts,
          keptAccounts: batchRes.keptAccounts,
          providerConnected: batchRes.providerConnected,
          quotaStats: snapAfter.quotaStats,
          accounts: snapAfter.accounts,
        });
      }
      if (route === "/api/accounts/cleanup-invalid/start" && req.method === "POST") {
        if (activeJob?.state === "running")
          return deny(res, 409, "批量导入正在运行，请等待完成后再清理失效号");
        if (activeMaintJob?.state === "running")
          return deny(res, 409, "已有后台检测任务在运行中，请稍候或先停止");
        const input = await bodyJSON(req);
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const built = await buildCleanupTargets(input);
        const dryRun = input?.dryRun === true;
        const controller = new AbortController();
        const job = {
          id: randomBytes(16).toString("hex"),
          mode: "cleanup",
          scope: built.scope,
          dryRun,
          state: built.targets.length ? "running" : "completed",
          started: clock(),
          finished: built.targets.length ? null : clock(),
          total: built.targets.length,
          done: 0, valid: 0, renewed: 0, failed: 0,
          quotaChecked: 0, quotaFailed: 0,
          removed: 0, recovered: 0, kept: 0,
          events: [], removedAccounts: [], keptAccounts: [],
          providerConnected: null,
          quotaStats: built.snapBefore?.quotaStats || null,
          accounts: built.snapBefore?.accounts || null,
          message: built.targets.length ? "" : "号池暂无账号",
          controller,
        };
        recentMaintJob = job;
        if (!built.targets.length) {
          return json(res, 200, { jobId: job.id, state: "completed", mode: job.mode, total: 0 });
        }
        activeMaintJob = job;
        queueMicrotask(async () => {
          try {
            const batchRes = await executeCleanupBatch({
              targets: built.targets,
              proxy: proxyCheck.proxy,
              dryRun,
              signal: controller.signal,
              concurrency: 5,
              onItem: (item, counters) => {
                job.done = counters.checked;
                job.removed = counters.removed;
                job.recovered = counters.recovered;
                job.kept = counters.kept;
                job.events.push({ ...item, at: clock() });
                if (job.events.length > 100) job.events.shift();
              },
            });
            job.removedAccounts = batchRes.removedAccounts;
            job.keptAccounts = batchRes.keptAccounts;
            job.providerConnected = batchRes.providerConnected;
            const snap = await buildAccountsSnapshot();
            job.quotaStats = snap.quotaStats;
            job.accounts = snap.accounts;
            job.state = controller.signal.aborted ? "canceled" : "completed";
            job.finished = clock();
          } catch (err) {
            job.state = controller.signal.aborted ? "canceled" : "error";
            job.message = controller.signal.aborted ? "清理任务已取消" : sanitizeStatsMessage(err?.message || "失效号检测失败");
            job.finished = clock();
          } finally {
            if (activeMaintJob === job) activeMaintJob = null;
          }
        });
        return json(res, 202, { jobId: job.id, state: "running", mode: job.mode, scope: job.scope, total: job.total });
      }
      if (route === "/api/maintenance/status" && req.method === "GET") {
        const job = activeMaintJob || (recentMaintJob && clock() - recentMaintJob.started < 30 * 60 * 1000 ? recentMaintJob : null);
        if (!job) return json(res, 200, { state: "idle" });
        return json(res, 200, {
          id: job.id,
          mode: job.mode,
          quotaOnly: job.quotaOnly === true,
          limitedOnly: job.limitedOnly === true,
          scope: job.scope || null,
          state: job.state,
          total: job.total,
          done: job.done,
          valid: job.valid,
          renewed: job.renewed,
          failed: job.failed,
          quotaChecked: job.quotaChecked,
          quotaFailed: job.quotaFailed,
          removed: job.removed,
          recovered: job.recovered,
          kept: job.kept,
          message: job.message || "",
          events: job.events,
          ...(job.state !== "running" ? {
            results: job.results || [],
            removedAccounts: job.removedAccounts || [],
            keptAccounts: job.keptAccounts || [],
            providerConnected: job.providerConnected,
            quotaStats: job.quotaStats,
            accounts: job.accounts,
          } : {}),
        });
      }
      if (route === "/api/maintenance/cancel" && req.method === "POST") {
        if (activeMaintJob?.state !== "running") return deny(res, 409, "当前没有进行中的后台检测任务");
        activeMaintJob.controller.abort();
        return json(res, 200, { cancelRequested: true });
      }
      if (route === "/api/settings" && req.method === "GET") {
        const [settings, proxyVault] = await Promise.all([readSettingsForGui(), readProxyVaultForGui()]);
        return json(res, 200, {
          settings: { ...settings, proxy: maskedProxyView(proxyVault, settings) },
          strategies: ROTATION_STRATEGIES.map((id) => ({ id, ...STRATEGY_LABELS[id] })),
          sweep: sweepStatus(),
        });
      }
      if (route === "/api/settings" && req.method === "POST") {
        const input = await bodyJSON(req);
        const proxyCheck = validateExtendedProxyConfig(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const alertCheck = validateAlertsSettingsInput(input?.alerts);
        if (alertCheck.error) return deny(res, 400, alertCheck.error);

        const [currentSettings, currentVault] = await Promise.all([readSettingsForGui(), readProxyVaultForGui()]);
        let nextVault = currentVault;
        const sanitizedInput = { ...(input && typeof input === "object" ? input : {}) };

        if (input?.proxy !== undefined) {
          const existingEffective = (currentVault.defaultProxy || currentVault.proxyPool.length)
            ? currentVault
            : currentSettings.proxy;
          const mergedProxy = mergeProxyPatchWithVault(existingEffective, input.proxy);
          const hasExtended = isExtendedProxy(mergedProxy.defaultProxy) || mergedProxy.proxyPool.some(isExtendedProxy);
          if (hasExtended) {
            nextVault = await writeProxyVaultForGui(mergedProxy);
            sanitizedInput.proxy = {
              defaultProxy: "",
              proxyPool: [],
              stickyBySlot: mergedProxy.stickyBySlot,
            };
          } else {
            nextVault = await writeProxyVaultForGui(emptyProxyVault());
            sanitizedInput.proxy = mergedProxy;
          }
        }

        const next = mergeSettings(currentSettings, sanitizedInput);
        await writeSettingsForGui(next);
        // The rotation cache in codex-pool uses a short TTL; drop it so the
        // very next image request follows the new strategy.
        try { invalidateRotationCache?.(); } catch {}
        return json(res, 200, {
          saved: true,
          settings: { ...next, proxy: maskedProxyView(nextVault, next) },
          strategies: ROTATION_STRATEGIES.map((id) => ({ id, ...STRATEGY_LABELS[id] })),
          sweep: sweepStatus(),
        });
      }
      if (route === "/api/alerts/test" && req.method === "POST") {
        const input = await bodyJSON(req);
        const current = await readSettingsForGui();
        const candidateUrl = typeof input?.webhookUrl === "string"
          ? input.webhookUrl.trim()
          : current.alerts.webhookUrl;
        const check = validateWebhookUrl(candidateUrl);
        if (check.error) return deny(res, 400, check.error);
        if (!check.url) return deny(res, 400, "请先填写告警 Webhook URL");
        const snap = await buildAccountsSnapshot();
        const merged = mergeSettings(current, {
          alerts: {
            ...(input?.alerts && typeof input.alerts === "object" ? input.alerts : {}),
            webhookUrl: check.url,
          },
        });
        const result = await alertSender({
          settings: merged,
          quotaStats: snap.quotaStats,
          testMode: true,
        });
        return json(res, result?.sent ? 200 : 502, {
          ok: result?.sent === true,
          status: result?.status || 0,
          reason: result?.reason || "",
        });
      }
      if (route === "/api/proxy/test" && req.method === "POST") {
        const input = await bodyJSON(req);
        const [settings, vault] = await Promise.all([readSettingsForGui(), readProxyVaultForGui()]);
        const existingEffective = (vault.defaultProxy || vault.proxyPool.length) ? vault : settings.proxy;
        let merged = existingEffective;
        if (input && (input.defaultProxy !== undefined || input.proxyPool !== undefined)) {
          const check = validateExtendedProxyConfig(input);
          if (check.error) return deny(res, 400, check.error);
          merged = mergeProxyPatchWithVault(existingEffective, input);
        }
        const candidates = [];
        if (merged.defaultProxy) candidates.push(merged.defaultProxy);
        for (const p of merged.proxyPool || []) candidates.push(p);
        if (!candidates.length) return deny(res, 400, "请先填写至少一个代理地址再测速");
        const results = await proxyTester(candidates);
        return json(res, 200, { ok: true, results });
      }
      if (route === "/api/accounts/batch" && req.method === "POST") {
        const input = await bodyJSON(req);
        const action = String(input?.action || "").trim();
        const rawIds = Array.isArray(input?.ids) ? input.ids.filter((x) => typeof x === "string" && x) : [];
        const uniqueIds = [...new Set(rawIds)].slice(0, 200);
        if (!uniqueIds.length) return deny(res, 400, "请先勾选至少一个账号");
        if (!["remove", "priority_on", "priority_off", "refresh"].includes(action)) {
          return deny(res, 400, "不支持的批量操作类型");
        }
        const rows = await poolRead();
        const rowById = new Map();
        for (const r of rows) {
          if (typeof r?.email === "string") {
            const id = who(r.email);
            accountIds.set(id, r.email);
            rowById.set(id, r);
          }
        }
        const targets = uniqueIds.map((id) => ({ id, row: rowById.get(id) })).filter((x) => x.row);
        if (!targets.length) return deny(res, 404, "所选账号不存在，请刷新列表后重试");

        if (action === "remove") {
          for (const { id, row } of targets) {
            await removeInvalidAccount(row, id);
          }
          let providerConnected = null;
          if (poolChange) {
            try {
              const sync = await poolChange();
              providerConnected = sync?.connected === true;
            } catch {}
          }
          const snap = await buildAccountsSnapshot();
          return json(res, 200, {
            ok: true,
            action,
            affected: targets.length,
            providerConnected,
            quotaStats: snap.quotaStats,
            accounts: snap.accounts,
          });
        }

        if (action === "priority_on" || action === "priority_off") {
          const enable = action === "priority_on";
          let nextSettings = await readSettingsForGui();
          for (const { row } of targets) {
            nextSettings = togglePrioritySlot(nextSettings, accountSlotTag(row.email), enable);
          }
          await writeSettingsForGui(nextSettings);
          try { invalidateRotationCache?.(); } catch {}
          return json(res, 200, {
            ok: true,
            action,
            affected: targets.length,
            priorityCount: nextSettings.rotation.prioritySlots.length,
          });
        }

        // action === "refresh" -> async maintenance job for selected rows
        if (activeJob?.state === "running")
          return deny(res, 409, "批量导入正在运行，请等待完成后再检测刷新");
        if (activeMaintJob?.state === "running")
          return deny(res, 409, "已有后台检测任务在运行中，请稍候或先停止");
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const controller = new AbortController();
        const job = {
          id: randomBytes(16).toString("hex"),
          mode: "refresh",
          quotaOnly: input?.quotaOnly === true,
          limitedOnly: false,
          state: "running",
          started: clock(),
          finished: null,
          total: targets.length,
          done: 0, valid: 0, renewed: 0, failed: 0,
          quotaChecked: 0, quotaFailed: 0,
          removed: 0, recovered: 0, kept: 0,
          events: [], results: [],
          providerConnected: null,
          quotaStats: null,
          accounts: null,
          message: "",
          controller,
        };
        recentMaintJob = job;
        activeMaintJob = job;
        queueMicrotask(async () => {
          try {
            const batchRes = await executeRefreshBatch({
              targets: targets.map((x) => x.row),
              proxy: proxyCheck.proxy,
              quotaOnly: job.quotaOnly,
              forceRenew: input?.force === true,
              signal: controller.signal,
              concurrency: 5,
              onItem: (item, counters) => {
                job.done++;
                job.valid = counters.valid;
                job.renewed = counters.renewed;
                job.failed = counters.failed;
                job.quotaChecked = counters.quotaChecked;
                job.quotaFailed = counters.quotaFailed;
                job.events.push({
                  id: item.id,
                  email: item.email,
                  status: item.status,
                  quotaOk: item.quotaOk,
                  imageQuota: item.imageQuota,
                  reason: item.quotaError || item.reason || "",
                  at: clock(),
                });
                if (job.events.length > 100) job.events.shift();
              },
            });
            job.results = batchRes.results;
            job.providerConnected = batchRes.providerConnected;
            const snap = await buildAccountsSnapshot();
            job.quotaStats = snap.quotaStats;
            job.accounts = snap.accounts;
            job.state = controller.signal.aborted ? "canceled" : "completed";
            job.finished = clock();
          } catch (err) {
            job.state = controller.signal.aborted ? "canceled" : "error";
            job.message = controller.signal.aborted ? "检测任务已取消" : sanitizeStatsMessage(err?.message || "后台检测失败");
            job.finished = clock();
          } finally {
            if (activeMaintJob === job) activeMaintJob = null;
          }
        });
        return json(res, 202, { jobId: job.id, state: "running", mode: job.mode, total: job.total });
      }
      if (route === "/api/backup/export" && req.method === "POST") {
        const input = await bodyJSON(req);
        const [rows, proxyVault, settings] = await Promise.all([
          poolRead(),
          readProxyVaultForGui(),
          readSettingsForGui(),
        ]);
        const backup = exportEncryptedBackup({
          accounts: rows,
          proxyVault,
          settings,
          passphrase: input?.passphrase,
        });
        const stamp = new Date(clock()).toISOString().slice(0, 10);
        return json(res, 200, {
          ok: true,
          filename: `gpt-pool-backup-${stamp}.enc.json`,
          accountCount: rows.length,
          backup,
        });
      }
      if (route === "/api/backup/restore" && req.method === "POST") {
        if (activeJob?.state === "running" || activeMaintJob?.state === "running") {
          return deny(res, 409, "当前有导入或检测任务正在运行，请稍后再恢复备份");
        }
        const input = await bodyJSON(req, 4 * 1024 * 1024 + 16384);
        const parsed = parseEncryptedBackup(input?.backup, input?.passphrase);
        let restoredAccounts = 0;
        for (const acc of parsed.accounts) {
          await poolWrite(acc);
          restoredAccounts++;
        }
        let restoredProxy = false;
        if (parsed.proxyVault && (parsed.proxyVault.defaultProxy || (parsed.proxyVault.proxyPool || []).length)) {
          const hasExt = isExtendedProxy(parsed.proxyVault.defaultProxy) ||
            (parsed.proxyVault.proxyPool || []).some(isExtendedProxy);
          if (hasExt) {
            await writeProxyVaultForGui(parsed.proxyVault);
            restoredProxy = true;
          }
        }
        let restoredSettings = false;
        if (parsed.settings) {
          const cur = await readSettingsForGui();
          await writeSettingsForGui(mergeSettings(cur, parsed.settings));
          restoredSettings = true;
        }
        try { invalidateRotationCache?.(); } catch {}
        let providerConnected = null;
        if (poolChange) {
          try {
            const sync = await poolChange();
            providerConnected = sync?.connected === true;
          } catch {}
        }
        return json(res, 200, {
          ok: true,
          restoredAccounts,
          restoredProxy,
          restoredSettings,
          providerConnected,
        });
      }
      if (route === "/api/sweep/run" && req.method === "POST") {
        if (!sweepController) return deny(res, 409, "定时巡检未启动");
        if (sweepController.isRunning()) return deny(res, 409, "巡检正在进行中");
        const summary = await sweepController.runNow();
        const snap = await buildAccountsSnapshot();
        return json(res, 200, { ...summary, quotaStats: snap.quotaStats, accounts: snap.accounts });
      }
      if (route === "/api/logs" && req.method === "GET") {
        const limit = clampLogLimit(uri.searchParams.get("limit"));
        const events = await readEventLog(limit);
        return json(res, 200, { events, limit });
      }
      if (route === "/api/priority" && req.method === "POST") {
        const input = await bodyJSON(req);
        const email = accountIds.get(input?.id);
        if (!email) return deny(res, 404, "Account not found; refresh list");
        if (typeof input?.priority !== "boolean") return deny(res, 400, "缺少 priority 布尔参数");
        const slotTag = accountSlotTag(email);
        const current = await readSettingsForGui();
        const next = togglePrioritySlot(current, slotTag, input.priority);
        await writeSettingsForGui(next);
        try { invalidateRotationCache?.(); } catch {}
        return json(res, 200, {
          ok: true,
          id: input.id,
          slotTag,
          priority: input.priority,
          prioritySlots: next.rotation.prioritySlots,
          priorityCount: next.rotation.prioritySlots.length,
        });
      }
      if (route === "/api/oauth/start" && req.method === "POST") {
        const input = await bodyJSON(req);
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const expectedEmail = accountIds.get(input?.id);
        if (input?.id !== undefined && !expectedEmail) return deny(res, 404, "账号不存在");
        cancelActiveOAuth();
        const flow = await oauthStart({
          proxy: proxyCheck.proxy,
          save: async (record) => {
            if (expectedEmail && who(record.email) !== input.id) throw new Error("请使用所选账号完成授权");
            await poolWrite(record);
            await recordWebAuthorization(record.email, resolvedStatsTarget);
          },
          onComplete: async ({ record, planType } = {}) => {
            if (poolChange) {
              try { await poolChange(); } catch {}
            }
            if (record && typeof probeQuota === "function") {
              try {
                const probe = await probeQuota(record, {
                  proxy: proxyCheck.proxy,
                  ...resolvedStatsTarget,
                  signal: AbortSignal.timeout(12_000),
                });
                if (probe?.ok) {
                  return {
                    imageQuota: probe.imageQuota ?? null,
                    planType: probe.planType || planType || null,
                    quotaChecked: true,
                  };
                }
              } catch {}
            }
            return {};
          },
        });
        activeOAuth = flow;
        return json(res, 200, { active: true, ...flow.status() });
      }
      if (route === "/api/oauth/status" && req.method === "GET") {
        if (!activeOAuth) return json(res, 200, { active: false, state: "idle" });
        const st = activeOAuth.status();
        return json(res, 200, { active: st.state === "waiting" || st.state === "exchanging", ...st });
      }
      if (route === "/api/oauth/open" && req.method === "POST") {
        if (!activeOAuth) return deny(res, 409, "当前没有进行中的网页授权会话，请先生成授权链接");
        const st = activeOAuth.status();
        if (st.state !== "waiting") return deny(res, 409, "当前网页授权会话已结束，请重新生成授权链接");
        try {
          openUrl(st.url);
          return json(res, 200, { opened: true });
        } catch (err) {
          return deny(res, 400, err?.message || "无法自动打开浏览器，请复制链接手动打开");
        }
      }
      if (route === "/api/oauth/callback" && req.method === "POST") {
        if (!activeOAuth) return deny(res, 409, "当前没有等待回调的网页授权会话，请先生成授权链接");
        const input = await bodyJSON(req);
        const raw = typeof input?.callbackUrl === "string" ? input.callbackUrl : "";
        const result = await activeOAuth.submitCallback(raw);
        return json(res, 200, { active: false, ...result });
      }
      if (route === "/api/oauth/cancel" && req.method === "POST") {
        cancelActiveOAuth();
        return json(res, 200, { active: false, state: "canceled" });
      }
      if (route === "/api/remove" && req.method === "POST") {
        const input = await bodyJSON(req);
        const email = accountIds.get(input?.id);
        if (!email) return deny(res, 404, "Account not found; refresh list");
        const slotTag = accountSlotTag(email);
        await poolRemove(email);
        forgetCapabilities(email);
        await removeAccountStats(email, resolvedStatsTarget).catch(() => {});
        const curSettings = await readSettingsForGui();
        if (curSettings.rotation.prioritySlots.includes(slotTag)) {
          await writeSettingsForGui(togglePrioritySlot(curSettings, slotTag, false)).catch(() => {});
          try { invalidateRotationCache?.(); } catch {}
        }
        accountIds.delete(input.id);
        // Removing the last account must sign out the linked provider too;
        // removing one of several must leave the pool connected.
        let providerConnected = null;
        let connectionError = false;
        if (poolChange) {
          try {
            const sync = await poolChange();
            providerConnected = sync?.connected === true;
          } catch {
            connectionError = true;
          }
        }
        return json(res, 200, { removed: true, providerConnected, connectionError });
      }
      return deny(res, 404, "Not found");
    } catch (err) {
      const status = Number.isInteger(err?.status) ? err.status : 422;
      // Never relay raw upstream/FS exceptions: they may expose credentials.
      const message = err?.status ? err.message :
        route === "/api/preview" ? "TXT 校验失败；请检查文件格式、大小和账号数量" :
        "操作失败；请检查账号池文件权限或本地服务";
      json(res, status, { error: message });
    }
  });
  return {
    server, sessions,
    setOnPoolChange(callback) { poolChange = callback; },
    async stageDraft(file) {
      let source;
      try { source = await readFile(file, "utf8"); }
      catch { throw new Error("无法读取选中的 TXT 文件"); }
      const parsed = parse(source);
      const filename = basename(file);
      stagePendingDraft(source, { filename, parsed });
      return {
        filename,
        count: parsed.accounts.length,
        errors: parsed.errors.length,
        firstError: parsed.errors[0] || null,
      };
    },
    /**
     * Providers -> GPTFree calls an OS-native file dialog, then imports in
     * the plugin host. No web page is opened. The progress is visible in
     * the SAME Magpie sidebar GUI, through /api/status.
     *
     * The sign-in returns on FIRST successful account; the rest can keep
     * importing in the background. The hook never returns a credential.
     */
    async startNativeImport(file, { signal, mode = "pool", skipInvalid = false, onFirstAccount = null } = {}) {
      if (mode !== "pool") throw new Error("Providers 入口仅支持独立 Token 号池");
      if (activeJob?.state === "running") throw new Error("已有批量导入任务正在运行，请在左侧菜单「GPT号池」页面查看进度");
      // Validate before launching any browser or calling upstream.
      let source;
      try { source = await readFile(file, "utf8"); }
      catch { throw new Error("无法读取选中的 TXT 文件"); }
      const parsed = parse(source);
      const filename = basename(file);
      if (parsed.accounts.length === 0 || (parsed.errors.length > 0 && !skipInvalid)) {
        stagePendingDraft(source, { filename, parsed });
        const firstErr = parsed.errors[0];
        const detail = firstErr ? `（第 ${firstErr.line} 行：${firstErr.reason}）` : "";
        throw new Error(
          parsed.errors.length > 0
            ? `账号 TXT 格式不正确，共 ${parsed.errors.length} 行错误${detail}；已自动暂存到左侧菜单「GPT号池」文本框，打开即可编辑或跳过错误行导入`
            : "账号 TXT 格式无效或为空，已预加载到左侧菜单「GPT号池」文本框检查"
        );
      }
      pendingDraft = null;
      const controller = new AbortController();
      const onAbort = () => controller.abort();
      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) controller.abort();
      const job = {
        id: randomBytes(16).toString("hex"),
        state: "running", mode: "pool", started: clock(),
        total: parsed.accounts.length, done: 0, added: 0,
        reused: 0, failed: 0, events: [], eventSeq: 0,
        controller, result: null, providerConnected: null, providerCount: null,
      };
      activeJob = job;
      recentJob = job;
      let resolveFirst;
      const first = new Promise(resolve => { resolveFirst = resolve; });
      let settled = false;
      const settleFirst = (result) => {
        if (settled) return;
        settled = true;
        resolveFirst(result);
      };
      queueMicrotask(async () => {
        let syncChain = Promise.resolve();
        try {
          const [settings, proxyVault] = await Promise.all([readSettingsForGui(), readProxyVaultForGui()]);
          const resolveBatchProxy = (acc) =>
            resolveVaultAccountProxy(proxyVault, settings, acc?.email, "")
            || resolveAccountProxy(settings, acc?.email, "");
          const answer = await batch({
            file, mode: "pool", consent: true, skipInvalid,
            concurrency: 3,
            resolveProxy: resolveBatchProxy,
            signal: controller.signal, read: async () => source,
            ...(statsStore !== undefined ? { statsStore: resolvedStatsTarget.statsStore } : {}),
            ...(statsFile !== undefined ? { statsFile: resolvedStatsTarget.statsFile } : {}),
            onProgress: (event) => {
              if (job.state !== "running") return;
              if (["added", "token_reused", "failed"].includes(event.state)) job.done++;
              if (["added", "token_reused"].includes(event.state)) {
                job.added++;
                const slotTag = typeof event.slotTag === "string" ? event.slotTag : "";
                const label = typeof event.accountLabel === "string" ? event.accountLabel :
                  typeof event.email === "string" ? event.email : "";
                if (!settled) {
                  try { onFirstAccount?.({ slotTag, label }); } catch {}
                  // The provider can be signed in now; no second login step.
                  settleFirst({ ok: true, slotTag, label });
                } else if (parsed.accounts.length > 1 && poolChange) {
                  syncChain = syncChain.then(() => poolChange()).catch(() => {});
                }
              }
              if (event.state === "token_reused") job.reused++;
              if (event.state === "failed") job.failed++;
              job.events.push({ ...event, seq: ++job.eventSeq, at: clock() });
              if (job.events.length > 250) job.events.shift();
            },
          });
          await syncChain;
          job.result = {
            total: answer.total, added: answer.added, reused: answer.reused,
            failed: answer.failed?.length || 0, duplicates: answer.duplicates || 0,
            invalid: answer.invalid?.length || 0,
          };
          job.added = answer.added;
          job.reused = answer.reused;
          job.failed = answer.failed?.length || 0;
          if (answer.added > 0 && poolChange) {
            try {
              const linked = await poolChange();
              job.providerConnected = linked?.connected === true;
              job.providerCount = Number(linked?.count ?? answer.added);
            } catch { job.providerConnected = false; }
          }
          settleFirst(answer.added ? { ok: true } : {
            ok: false, error: "没有账号成功入池；请在左侧菜单「GPT号池」页面查看失败原因",
          });
          job.state = controller.signal.aborted ? "canceled" : "completed";
        } catch {
          await syncChain;
          if (job.added > 0 && poolChange) {
            try {
              const linked = await poolChange();
              job.providerConnected = linked?.connected === true;
              job.providerCount = Number(linked?.count ?? job.added);
            } catch {}
          }
          settleFirst({ ok: false, error: controller.signal.aborted ?
            "批量导入已取消" : "导入失败，请在左侧菜单「GPT号池」页面查看详情" });
          job.state = controller.signal.aborted ? "canceled" : "error";
          job.message = controller.signal.aborted ? "已取消" : "账号导入任务失败";
        } finally {
          signal?.removeEventListener("abort", onAbort);
          source = "";
          if (activeJob === job) activeJob = null;
        }
      });
      return { jobId: job.id, first, cancel: () => controller.abort() };
    },
    async listen() {
      // A non-loopback bind would expose password/TOTP import to the LAN.
      if (bind !== "127.0.0.1") throw new Error("GUI service can only bind 127.0.0.1");
      await new Promise((resolve, reject) => {
        const failed = (e) => { server.off("listening", resolve); reject(e); };
        server.once("error", failed);
        server.once("listening", () => { server.off("error", failed); resolve(); });
        server.listen(port, bind);
      });
      // The sweep only starts once the service is actually serving, so a host
      // restart that fails to bind does not leave a timer behind.
      startSweeper();
      return server.address();
    },
    async close() {
      stopSweeper();
      cancelActiveOAuth();
      activeMaintJob?.controller?.abort();
      for (const s of sessions.values()) s.job?.controller?.abort();
      if (server.listening) {
        await new Promise((resolve) => server.close(resolve));
      }
      await savingSessions.catch(() => {});
    },
    get listening() { return server.listening; },
  };
}

/**
 * A Magpie plugin-host restart starts the new host while the previous one is
 * still shutting down, so the GUI port is briefly held by the old host. A
 * single bind attempt lost that race and left the sidebar page answering
 * "connection refused" (502) until the next restart. Keep retrying a busy
 * port for a bounded window; every caller shares the one attempt in flight.
 */
export const GUI_BIND_RETRY_MS = 30_000;
const GUI_BIND_RETRY_EVERY_MS = 250;

let activeService;
let starting;
export async function startGuiServer({
  port = GUI_PORT, onPoolChange = null,
  retryFor = GUI_BIND_RETRY_MS, retryEvery = GUI_BIND_RETRY_EVERY_MS,
} = {}) {
  if (activeService?.listening) {
    if (onPoolChange) activeService.setOnPoolChange(onPoolChange);
    return activeService;
  }
  if (starting) {
    const service = await starting;
    if (onPoolChange) service.setOnPoolChange(onPoolChange);
    return service;
  }
  starting = (async () => {
    const service = createGuiService({ port, onPoolChange });
    const deadline = Date.now() + retryFor;
    for (;;) {
      try {
        await service.listen();
        activeService = service;
        return service;
      } catch (err) {
        if (err?.code === "EADDRINUSE" && Date.now() < deadline) {
          await new Promise((resolve) => setTimeout(resolve, retryEvery));
          continue;
        }
        throw new Error("GPT号池 GUI service could not bind to 127.0.0.1:" + port + " (" +
          (err?.code === "EADDRINUSE" ? "port already in use" : "startup failure") + ")");
      }
    }
  })();
  try { return await starting; }
  finally { starting = undefined; }
}
