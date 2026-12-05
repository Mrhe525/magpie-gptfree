/**
 * Scheduled quota sweep for the GPT号池.
 *
 * Re-checks each pooled account's remaining image quota on a timer so the pool
 * stops trusting week-old numbers: `imageQuota` used to be written only by a
 * manual "检测刷新" or by a 429, which left the GUI showing stale counts and
 * kept the queue ordering wrong.
 *
 * A sweep calls only `/backend-api/conversation/init` (via checkWebImageQuota),
 * which does not consume an image generation. Accounts checked recently are
 * skipped, the sweep is aborted if the host shuts down, and one bad account
 * never stops the rest.
 */
import { probeAccountImageQuota, refreshPoolAccount } from "./codex-pool.mjs";
import { accessTokenState } from "./credentials.mjs";
import { evaluateAndSendAlert } from "./pool-alerts.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { resolveAccountProxy } from "./pool-settings.mjs";
import { deriveImageAvailability, readPoolStats, summarizePoolStats } from "./pool-stats.mjs";
import { emptyProxyVault, readProxyVault, resolveVaultAccountProxy } from "./proxy-vault.mjs";
import { poolDir } from "./pool-vault.mjs";
import { publicPoolEvent } from "./pool-event.mjs";
import { appendFile, mkdir, rename, stat } from "node:fs/promises";
import { join } from "node:path";

const EVENTS_FILE = "pool-events.jsonl";
const MAX_EVENTS_BYTES = 2 * 1024 * 1024;
const MAX_RECOVERY_TIMER_MS = 24 * 60 * 60 * 1000;
const RECOVERY_GRACE_MS = 2_000;

let eventQueue = Promise.resolve();

/** Decode JWT exp claim in milliseconds, or null if absent/malformed. */
export function tokenExpiresAtMs(accessToken) {
  if (typeof accessToken !== "string") return null;
  const parts = accessToken.split(".");
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    const exp = Number(payload?.exp);
    return Number.isFinite(exp) && exp > 0 ? exp * 1000 : null;
  } catch {
    return null;
  }
}

/** Return true when an account's token is expired or within `renewBeforeHours` of expiry. */
export function isAccountExpiringSoon(account, { nowMs = Date.now(), renewBeforeHours = 24 } = {}) {
  const token = account?.accessToken;
  if (accessTokenState(token, nowMs).state !== "unexpired_unverified") return true;
  const expMs = tokenExpiresAtMs(token);
  if (expMs === null) return false;
  const windowMs = Math.max(1, Number(renewBeforeHours) || 24) * 3600 * 1000;
  return expMs - nowMs <= windowMs;
}

function accountStatsRecord(row, stats) {
  if (!row || typeof row.email !== "string" || !stats?.accounts) return null;
  return stats.accounts[accountSlotTag(row.email)] || null;
}

function accountLastCheckedMs(row, rec) {
  const checkedAt = rec?.quotaCheckedAt ?? row?.quotaCheckedAt ?? null;
  return checkedAt ? Date.parse(checkedAt) : NaN;
}

/** Return true if any limited account has reached its recovery time without being re-checked yet. */
export function hasDueRecoveryAccounts(rows, stats, nowMs = Date.now()) {
  if (!Array.isArray(rows) || !rows.length) return false;
  for (const row of rows) {
    if (typeof row?.email !== "string" || !row.email.includes("@")) continue;
    if (deriveImageAvailability(row, stats, nowMs).state === "recheck") return true;
  }
  return false;
}

/** Earliest future recovery delay (ms) among currently limited accounts, or null if none. */
export function nextCooldownRecoveryMs(rows, stats, nowMs = Date.now()) {
  if (!Array.isArray(rows) || !rows.length) return null;
  let earliestResetMs = Infinity;
  for (const row of rows) {
    if (typeof row?.email !== "string" || !row.email.includes("@")) continue;
    const view = deriveImageAvailability(row, stats, nowMs);
    if (view.state !== "limited") continue;
    const resetMs = Date.parse(view.nextCheckAt);
    if (Number.isFinite(resetMs) && resetMs > nowMs && resetMs < earliestResetMs) {
      earliestResetMs = resetMs;
    }
  }
  if (!Number.isFinite(earliestResetMs)) return null;
  return Math.min(MAX_RECOVERY_TIMER_MS, Math.max(1_000, earliestResetMs - nowMs + RECOVERY_GRACE_MS));
}

/** Append one audit line to the pool event log. Never throws. */
export function recordEvent(entry, { file = undefined } = {}) {
  const target = file === false ? null : file !== undefined ? file : join(poolDir(), EVENTS_FILE);
  if (!target) return Promise.resolve();
  const event = publicPoolEvent({ ...entry, t: new Date().toISOString() });
  if (!event) return Promise.resolve();
  const line = JSON.stringify(event) + "\n";
  eventQueue = eventQueue.then(async () => {
    try {
      let size = 0;
      try { size = (await stat(target)).size; } catch {}
      if (size > MAX_EVENTS_BYTES) await rename(target, target + ".1").catch(() => {});
      await mkdir(join(target, ".."), { recursive: true, mode: 0o700 }).catch(() => {});
      await appendFile(target, line, { mode: 0o600 });
    } catch {
      // An unwritable log must never break the pool.
    }
  }, () => {});
  return eventQueue;
}

/**
 * One pass over the pool.
 *
 * @returns {Promise<{checked:number, skipped:number, ok:number, failed:number,
 *                    rateLimited:number, aborted:boolean}>}
 */
export async function runQuotaSweep({
  poolRead,
  nowMs = Date.now(),
  staleAfterMinutes = 120,
  isBusy = () => false,
  pauseDuringImport = true,
  signal,
  probe = probeAccountImageQuota,
  renew = refreshPoolAccount,
  autoRenewEnabled = false,
  renewBeforeHours = 24,
  maxRenewPerSweep = 5,
  onRenewed = null,
  record = recordEvent,
  statsTarget = {},
  proxy = "",
  resolveProxy = null,
  onAccount = null,
} = {}) {
  const summary = {
    checked: 0,
    skipped: 0,
    ok: 0,
    failed: 0,
    rateLimited: 0,
    renewed: 0,
    renewFailed: 0,
    deactivated: 0,
    aborted: false,
  };
  if (pauseDuringImport && isBusy()) {
    summary.aborted = true;
    return summary;
  }

  let rows = [];
  try { rows = await poolRead(); } catch { return summary; }
  rows = Array.isArray(rows) ? rows : [];

  const rawStale = Number(staleAfterMinutes);
  const staleMs = rawStale === 0
    ? 0
    : Math.max(5, Number.isFinite(rawStale) && rawStale > 0 ? rawStale : 120) * 60 * 1000;
  let stats = null;
  if (statsTarget?.statsStore || statsTarget?.statsFile) {
    stats = await readPoolStats(statsTarget).catch(() => null);
  }

  const proxyFor = (row) => (typeof resolveProxy === "function" ? (resolveProxy(row) || "") : (proxy || ""));
  const renewedEmails = new Set();

  // Phase 1: Staggered proactive renewal for tokens nearing expiry (prevents mass expiration).
  if (autoRenewEnabled && typeof renew === "function") {
    const cap = Math.max(1, Math.min(50, Math.trunc(Number(maxRenewPerSweep) || 5)));
    const renewDue = [];
    for (const row of rows) {
      if (typeof row?.email !== "string" || !row.email.includes("@")) continue;
      const rec = accountStatsRecord(row, stats);
      if (rec?.deactivated === true) continue;
      const hasRenewCreds = Boolean(row.password && row.totp) || Boolean(row.refreshToken);
      if (!hasRenewCreds) continue;
      if (!isAccountExpiringSoon(row, { nowMs, renewBeforeHours })) continue;
      renewDue.push({ row, expMs: tokenExpiresAtMs(row.accessToken) ?? 0 });
    }
    renewDue.sort((a, b) => a.expMs - b.expMs);
    for (const { row } of renewDue.slice(0, cap)) {
      if (signal?.aborted) { summary.aborted = true; break; }
      if (pauseDuringImport && isBusy()) { summary.aborted = true; break; }
      try {
        const outcome = await renew(row, {
          includeQuota: true,
          forceRenew: true,
          proxy: proxyFor(row),
          ...statsTarget,
          signal,
        });
        if (outcome?.ok === true) {
          summary.renewed++;
          renewedEmails.add(row.email.toLowerCase());
          if (outcome.quotaOk === true) {
            summary.checked++;
            if (outcome.imageQuota === 0) summary.rateLimited++;
            else summary.ok++;
          }
          await record({ event: "quota_sweep", ok: true, renewed: 1 });
        } else {
          summary.renewFailed++;
          if (outcome?.deactivated === true) summary.deactivated++;
          await record({ event: "quota_sweep", ok: false, ...(outcome?.deactivated ? { code: "account_deactivated" } : {}) });
        }
      } catch {
        summary.renewFailed++;
        await record({ event: "quota_sweep", ok: false });
      }
    }
    if (summary.renewed > 0 && typeof onRenewed === "function") {
      try { await onRenewed(); } catch {}
    }
    if (summary.aborted) {
      await record({ event: "quota_sweep_done", accounts: rows.length, ...summary });
      return summary;
    }
    if (statsTarget?.statsStore || statsTarget?.statsFile) {
      stats = await readPoolStats(statsTarget).catch(() => stats);
    }
  }

  const due = [];
  for (const row of rows) {
    if (typeof row?.email !== "string" || !row.email.includes("@")) continue;
    if (renewedEmails.has(row.email.toLowerCase())) continue;
    const rec = accountStatsRecord(row, stats);
    const lastMs = accountLastCheckedMs(row, rec);
    // Rate-limited accounts whose cooldown just expired are re-checked immediately
    // even if their previous check was well within staleAfterMinutes.
    const { state } = deriveImageAvailability(row, stats, nowMs);
    if (rec?.deactivated || rec?.requiresAuthorization || state === "cooldown" || state === "limited") {
      summary.skipped++;
      continue;
    }
    if (state === "recheck") {
      due.push(row);
      continue;
    }
    // Accounts never checked are always due; recently checked ones are skipped
    // so a short interval does not hammer chatgpt.com.
    if (staleMs > 0 && Number.isFinite(lastMs) && nowMs - lastMs < staleMs) {
      summary.skipped++;
      continue;
    }
    due.push(row);
  }

  for (const row of due) {
    if (signal?.aborted) { summary.aborted = true; break; }
    if (pauseDuringImport && isBusy()) { summary.aborted = true; break; }
    summary.checked++;
    let outcome;
    try {
      outcome = await probe(row, { proxy: proxyFor(row), ...statsTarget, signal, source: "sweep" });
    } catch {
      summary.failed++;
      await record({ event: "quota_sweep", ok: false });
      continue;
    }
    if (outcome?.ok === true) {
      if (outcome.rateLimited) summary.rateLimited++;
      else summary.ok++;
    } else {
      summary.failed++;
    }
    if (typeof onAccount === "function") {
      try { onAccount(row, outcome); } catch {}
    }
  }

  await record({
    event: "quota_sweep_done",
    accounts: rows.length,
    ...summary,
  });
  return summary;
}

/**
 * Start the recurring sweep. Returns a controller with `stop()` and `runNow()`.
 *
 * The timer is unref'd so a sweep never keeps the plugin host alive, and the
 * first pass runs shortly after start (the host restarts often, so waiting a
 * whole interval would mean the GUI stays stale).
 */
export function startQuotaSweep({
  readSettings,
  readProxyConfig = null,
  poolRead,
  isBusy = () => false,
  probe,
  renew,
  onRenewed = null,
  record,
  statsTarget = {},
  proxy = "",
  log = () => {},
  initialDelayMs = 20_000,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
} = {}) {
  let stopped = false;
  let timer = null;
  let recoveryTimer = null;
  let running = false;
  let controller = null;

  async function settings() {
    try { return await readSettings(); }
    catch { return { sweep: { enabled: false, intervalMinutes: 0, staleAfterMinutes: 120, pauseDuringImport: true } }; }
  }

  async function loadProxyVault() {
    if (typeof readProxyConfig !== "function") return emptyProxyVault();
    try { return await readProxyConfig(); }
    catch { return emptyProxyVault(); }
  }

  async function maybeSendAlert(cfg, summary) {
    if (!cfg?.alerts?.enabled || !cfg?.alerts?.webhookUrl) return;
    try {
      const [rows, stats] = await Promise.all([
        poolRead(),
        statsTarget?.statsStore || statsTarget?.statsFile ? readPoolStats(statsTarget).catch(() => null) : null,
      ]);
      const { quotaStats } = summarizePoolStats(rows, stats);
      await evaluateAndSendAlert({ settings: cfg, quotaStats, sweepSummary: summary });
    } catch {}
  }

  function clearRecoveryTimer() {
    if (recoveryTimer) {
      clearTimer(recoveryTimer);
      recoveryTimer = null;
    }
  }

  async function scheduleRecovery() {
    clearRecoveryTimer();
    if (stopped) return;
    let rows = [];
    try { rows = await poolRead(); } catch { return; }
    let stats = null;
    if (statsTarget?.statsStore || statsTarget?.statsFile) {
      stats = await readPoolStats(statsTarget).catch(() => null);
    }
    const delayMs = nextCooldownRecoveryMs(rows, stats);
    if (delayMs === null || stopped) return;
    recoveryTimer = setTimer(() => { void tick({ keepIntervalTimer: true }); }, delayMs);
    recoveryTimer?.unref?.();
  }

  function schedule(minutes) {
    if (timer) {
      clearTimer(timer);
      timer = null;
    }
    if (stopped) return;
    if (!minutes || minutes <= 0) {
      return;
    }
    timer = setTimer(() => { void tick(); }, minutes * 60 * 1000);
    timer?.unref?.();
  }

  async function tick({ keepIntervalTimer = false } = {}) {
    if (stopped || running) return;
    const cfg = await settings();
    if (stopped || running) return;
    if (!cfg.sweep.enabled) {
      clearRecoveryTimer();
      schedule(0);
      return;
    }
    running = true;
    controller = new AbortController();
    try {
      const pVault = await loadProxyVault();
      const summary = await runQuotaSweep({
        poolRead,
        staleAfterMinutes: cfg.sweep.staleAfterMinutes,
        isBusy,
        pauseDuringImport: cfg.sweep.pauseDuringImport,
        autoRenewEnabled: cfg.sweep?.autoRenewEnabled === true,
        renewBeforeHours: cfg.sweep?.renewBeforeHours ?? 24,
        maxRenewPerSweep: cfg.sweep?.maxRenewPerSweep ?? 5,
        signal: controller.signal,
        probe,
        renew,
        onRenewed,
        record,
        statsTarget,
        proxy,
        resolveProxy: (row) => resolveVaultAccountProxy(pVault, cfg, row?.email, proxy) || resolveAccountProxy(cfg, row?.email, proxy),
      });
      log(`quota sweep: checked=${summary.checked} ok=${summary.ok} ` +
        `renewed=${summary.renewed} rateLimited=${summary.rateLimited} failed=${summary.failed} skipped=${summary.skipped}`);
      await maybeSendAlert(cfg, summary);
    } catch (err) {
      log("quota sweep failed");
    } finally {
      running = false;
      controller = null;
    }
    if (!keepIntervalTimer) schedule(cfg.sweep.intervalMinutes);
    await scheduleRecovery();
  }

  // Kick off shortly after start so a restarted host refreshes promptly.
  const kickoff = setTimer(() => { void tick(); }, Math.max(0, initialDelayMs));
  kickoff?.unref?.();

  return {
    stop() {
      stopped = true;
      if (timer) clearTimer(timer);
      clearRecoveryTimer();
      clearTimer(kickoff);
      controller?.abort();
    },
    async runNow() {
      if (stopped || running) return { aborted: true };
      const cfg = await settings();
      if (stopped || running) return { aborted: true };
      running = true;
      controller = new AbortController();
      let summary;
      try {
        const pVault = await loadProxyVault();
        summary = await runQuotaSweep({
          poolRead,
          staleAfterMinutes: 0,
          isBusy,
          pauseDuringImport: false,
          autoRenewEnabled: cfg.sweep?.autoRenewEnabled === true,
          renewBeforeHours: cfg.sweep?.renewBeforeHours ?? 24,
          maxRenewPerSweep: cfg.sweep?.maxRenewPerSweep ?? 5,
          signal: controller.signal,
          probe,
          renew,
          onRenewed,
          record,
          statsTarget,
          proxy,
          resolveProxy: (row) => resolveVaultAccountProxy(pVault, cfg, row?.email, proxy) || resolveAccountProxy(cfg, row?.email, proxy),
        });
        await maybeSendAlert(cfg, summary);
      } finally {
        running = false;
        controller = null;
      }
      schedule(cfg.sweep.enabled ? cfg.sweep.intervalMinutes : 0);
      await scheduleRecovery();
      return summary;
    },
    async runRecovery() {
      if (stopped || running) return { aborted: true };
      const cfg = await settings();
      if (stopped || running || !cfg.sweep.enabled) return { aborted: true };
      running = true;
      controller = new AbortController();
      let summary;
      try {
        const pVault = await loadProxyVault();
        summary = await runQuotaSweep({
          poolRead,
          staleAfterMinutes: cfg.sweep.staleAfterMinutes,
          isBusy,
          pauseDuringImport: cfg.sweep.pauseDuringImport,
          autoRenewEnabled: cfg.sweep?.autoRenewEnabled === true,
          renewBeforeHours: cfg.sweep?.renewBeforeHours ?? 24,
          maxRenewPerSweep: cfg.sweep?.maxRenewPerSweep ?? 5,
          signal: controller.signal,
          probe,
          renew,
          onRenewed,
          record,
          statsTarget,
          proxy,
          resolveProxy: (row) => resolveVaultAccountProxy(pVault, cfg, row?.email, proxy) || resolveAccountProxy(cfg, row?.email, proxy),
        });
        log(`cooldown recovery sweep: checked=${summary.checked} ok=${summary.ok} ` +
          `renewed=${summary.renewed} rateLimited=${summary.rateLimited} failed=${summary.failed}`);
        await maybeSendAlert(cfg, summary);
      } finally {
        running = false;
        controller = null;
      }
      await scheduleRecovery();
      return summary;
    },
    isRunning: () => running,
  };
}
