import { strict as assert } from "node:assert";
import { test } from "node:test";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ROTATION_STRATEGIES,
  createDefaultSettings,
  mergeSettings,
  normalizeSettings,
  readSettings,
  resolveAccountProxy,
  validateProxySettingsInput,
  writeSettings,
} from "../lib/pool-settings.mjs";
import { isAccountExpiringSoon, runQuotaSweep, startQuotaSweep } from "../lib/quota-sweep.mjs";
import { createInMemoryStatsStore, describeFailureReason, readErrorBreakdown, readPoolStats, recordImageCall, recordQuotaCheck, resetCallStats } from "../lib/pool-stats.mjs";
import { listPool, removePool, upsertPool } from "../lib/pool-vault.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";
import { rotateAccountsForTest } from "../lib/codex-pool.mjs";
import { createGuiService } from "../lib/gui-service.mjs";
import {
  isProxyCoolingDown,
  maskProxyUrl,
  mergeProxyPatchWithVault,
  readProxyVault,
  recordProxyOutcome,
  resetProxyHealthForTest,
  resolveVaultAccountProxy,
  testProxyEndpoints,
  writeProxyVault,
} from "../lib/proxy-vault.mjs";
import { exportEncryptedBackup, parseEncryptedBackup, validateBackupPassphrase } from "../lib/pool-backup.mjs";
import { appendPoolEvent, publicPoolEvent } from "../lib/pool-event.mjs";
import {
  evaluateAndSendAlert,
  formatWebhookPayload,
  resetAlertCooldownForTest,
} from "../lib/pool-alerts.mjs";

async function tempDir(tag) {
  return mkdtemp(join(tmpdir(), `gptfree-${tag}-`));
}

// --- settings ------------------------------------------------------------

test("settings defaults are valid and cover every rotation strategy", () => {
  const defaults = createDefaultSettings();
  assert.ok(ROTATION_STRATEGIES.includes(defaults.rotation.strategy));
  assert.equal(defaults.sweep.enabled, true);
  assert.ok(defaults.sweep.intervalMinutes > 0);
  // Round-tripping the defaults must not change them.
  assert.deepEqual(normalizeSettings(defaults), defaults);
  assert.deepEqual(normalizeSettings(undefined), defaults);
  assert.deepEqual(normalizeSettings("garbage"), defaults);
});

test("settings reject an unknown strategy and clamp out-of-range numbers", () => {
  const bad = normalizeSettings({
    rotation: { strategy: "random-evil", skipRateLimited: "yes" },
    sweep: { intervalMinutes: -5, staleAfterMinutes: 999999 },
  });
  assert.equal(bad.rotation.strategy, "preferred");
  assert.equal(bad.rotation.skipRateLimited, true);
  assert.equal(bad.sweep.intervalMinutes, 0);
  assert.equal(bad.sweep.staleAfterMinutes, 24 * 60);
});

test("settings persist across a restart and never store credentials", async () => {
  const dir = await tempDir("settings");
  const file = join(dir, "pool-settings.json");
  try {
    assert.equal((await readSettings({ file })).rotation.strategy, "preferred");
    await writeSettings(mergeSettings(null, {
      rotation: { strategy: "quotaFirst", respectPreferredSlot: false },
      sweep: { intervalMinutes: 45 },
    }), { file });

    const reread = await readSettings({ file });
    assert.equal(reread.rotation.strategy, "quotaFirst");
    assert.equal(reread.rotation.respectPreferredSlot, false);
    assert.equal(reread.sweep.intervalMinutes, 45);

    const raw = await readFile(file, "utf8");
    assert.ok(!raw.includes("@"), "settings must not contain emails");
    assert.ok(!raw.includes("eyJ"), "settings must not contain tokens");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a corrupt settings file falls back to defaults instead of throwing", async () => {
  const dir = await tempDir("settings-bad");
  const file = join(dir, "pool-settings.json");
  try {
    await writeFile(file, "{ not json", "utf8");
    const settings = await readSettings({ file });
    assert.equal(settings.rotation.strategy, "preferred");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// --- scheduled sweep -----------------------------------------------------

test("quota sweep skips recently checked accounts and reports per-account results", async () => {
  const nowMs = Date.now();
  const rows = [
    { email: "fresh@example.com", quotaCheckedAt: new Date(nowMs - 60_000).toISOString() },
    { email: "stale@example.com", quotaCheckedAt: new Date(nowMs - 5 * 3600_000).toISOString() },
    { email: "never@example.com", quotaCheckedAt: null },
  ];
  const probed = [];
  const summary = await runQuotaSweep({
    poolRead: async () => rows,
    nowMs,
    staleAfterMinutes: 120,
    probe: async (row) => {
      probed.push(row.email);
      return { ok: true, imageQuota: 12, rateLimited: false };
    },
    record: async () => {},
  });

  assert.deepEqual(probed.sort(), ["never@example.com", "stale@example.com"]);
  assert.equal(summary.checked, 2);
  assert.equal(summary.skipped, 1);
  assert.equal(summary.ok, 2);
});

test("quota sweep counts rate-limited accounts and survives one failing probe", async () => {
  const rows = [{ email: "a@example.com" }, { email: "b@example.com" }, { email: "c@example.com" }];
  const summary = await runQuotaSweep({
    poolRead: async () => rows,
    probe: async (row) => {
      if (row.email === "a@example.com") return { ok: true, imageQuota: 0, rateLimited: true };
      if (row.email === "b@example.com") throw new Error("network down");
      return { ok: true, imageQuota: 5, rateLimited: false };
    },
    record: async () => {},
  });
  assert.equal(summary.checked, 3);
  assert.equal(summary.rateLimited, 1);
  assert.equal(summary.failed, 1);
  assert.equal(summary.ok, 1);
});

test("quota sweep aborts while an import is running", async () => {
  let probed = 0;
  const summary = await runQuotaSweep({
    poolRead: async () => [{ email: "a@example.com" }],
    isBusy: () => true,
    pauseDuringImport: true,
    probe: async () => { probed++; return { ok: true }; },
    record: async () => {},
  });
  assert.equal(probed, 0);
  assert.equal(summary.aborted, true);
});

test("a sweep also respects a mid-run abort signal", async () => {
  const controller = new AbortController();
  const seen = [];
  const summary = await runQuotaSweep({
    poolRead: async () => [
      { email: "a@example.com" }, { email: "b@example.com" }, { email: "c@example.com" },
    ],
    signal: controller.signal,
    probe: async (row) => {
      seen.push(row.email);
      controller.abort();
      return { ok: true, imageQuota: 3 };
    },
    record: async () => {},
  });
  assert.equal(seen.length, 1);
  assert.equal(summary.aborted, true);
});

test("the sweep timer runs, records an event, and stops cleanly", async () => {
  const timers = [];
  const events = [];
  const controller = startQuotaSweep({
    readSettings: async () => ({
      rotation: {},
      sweep: { enabled: true, intervalMinutes: 30, staleAfterMinutes: 60, pauseDuringImport: true },
    }),
    poolRead: async () => [{ email: "a@example.com" }],
    probe: async () => ({ ok: true, imageQuota: 9, rateLimited: false }),
    record: async (entry) => { events.push(entry); },
    setTimer: (fn, ms) => { timers.push({ fn, ms }); return { unref() {} }; },
    clearTimer: () => {},
    initialDelayMs: 0,
  });
  try {
    // The kickoff timer fires the first pass.
    await timers[0].fn();
    await new Promise((resolve) => setImmediate(resolve));
    assert.ok(events.some((e) => e.event === "quota_sweep_done"));
    // A follow-up timer was scheduled for the configured interval.
    assert.ok(timers.some((t) => t.ms === 30 * 60 * 1000));
  } finally {
    controller.stop();
  }
});

// --- rotation ordering ---------------------------------------------------

test("quotaFirst puts accounts with more remaining quota first", () => {
  const accounts = [
    { email: "low@example.com" },
    { email: "high@example.com" },
    { email: "unknown@example.com" },
  ];
  const stats = {
    accounts: {
      [accountSlotTag("low@example.com")]: { imageQuota: 1, limitedUntil: null },
      [accountSlotTag("high@example.com")]: { imageQuota: 25, limitedUntil: null },
    },
  };
  const ordered = rotateAccountsForTest(accounts, stats, {
    strategy: "quotaFirst",
    skipRateLimited: true,
    preferredSlot: "",
    respectPreferredSlot: true,
  });
  assert.equal(ordered[0].email, "high@example.com");
  assert.equal(ordered[ordered.length - 1].email, "unknown@example.com");
});

test("a rate-limited account is pushed to the back under every strategy", () => {
  const future = new Date(Date.now() + 3600_000).toISOString();
  const stats = {
    accounts: {
      [accountSlotTag("dead@example.com")]: { imageQuota: 0, limitedUntil: future },
      [accountSlotTag("alive@example.com")]: { imageQuota: 5, limitedUntil: null },
    },
  };
  for (const strategy of ["preferred", "roundRobin", "quotaFirst"]) {
    const ordered = rotateAccountsForTest(
      [{ email: "dead@example.com" }, { email: "alive@example.com" }],
      stats,
      { strategy, skipRateLimited: true, preferredSlot: "", respectPreferredSlot: true },
    );
    assert.equal(ordered[ordered.length - 1].email, "dead@example.com", strategy);
  }
});

test("skipRateLimited=false keeps the parked account in place", () => {
  const future = new Date(Date.now() + 3600_000).toISOString();
  const stats = {
    accounts: { [accountSlotTag("b@example.com")]: { imageQuota: 0, limitedUntil: future } },
  };
  const ordered = rotateAccountsForTest(
    [{ email: "a@example.com" }, { email: "b@example.com" }],
    stats,
    { strategy: "preferred", skipRateLimited: false, preferredSlot: "", respectPreferredSlot: true },
  );
  assert.equal(ordered.length, 2);
});

// --- rotation ordering through the GUI service ---------------------------

/** Same shape as gui.test.mjs's harness: fetch the page, reuse its capability. */
async function openService(options = {}) {
  const service = createGuiService({ port: 0, ...options });
  const address = await service.listen();
  const base = "http://127.0.0.1:" + address.port + "/";
  const entry = await fetch(base + "ui");
  const html = await entry.text();
  const token = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
  assert.ok(token, "page capability issued");
  const api = async (route, body) => {
    const headers = { Origin: "null", "X-GPTFree-Session": token };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(base + "api/" + route, {
      method: body === undefined ? "GET" : "POST",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const json = await response.json();
    assert.equal(response.status, 200, JSON.stringify(json));
    return json;
  };
  return { service, api, close: () => service.close() };
}

test("GUI settings endpoint saves the strategy and reports sweep status", async () => {
  const dir = await tempDir("gui-settings");
  const harness = await openService({
    poolRead: async () => [],
    statsStore: createInMemoryStatsStore(),
    sessionFile: false,
    settingsFile: join(dir, "pool-settings.json"),
    eventsFile: join(dir, "pool-events.jsonl"),
    startSweep: null,
  });
  try {
    const saved = await harness.api("settings", {
      rotation: { strategy: "quotaFirst", skipRateLimited: true },
      sweep: { intervalMinutes: 15 },
    });
    assert.equal(saved.settings.rotation.strategy, "quotaFirst");
    assert.equal(saved.settings.sweep.intervalMinutes, 15);
    assert.ok(Array.isArray(saved.strategies));
    assert.ok(saved.strategies.some((s) => s.id === "quotaFirst"));

    const readBack = await harness.api("settings");
    assert.equal(readBack.settings.rotation.strategy, "quotaFirst");
  } finally {
    await harness.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("GUI logs endpoint returns newest-last events and honours the limit", async () => {
  const dir = await tempDir("gui-logs");
  const eventsFile = join(dir, "pool-events.jsonl");
  const lines = Array.from({ length: 12 }, (_, i) =>
    JSON.stringify({ t: new Date().toISOString(), event: "image_call", slot: `s${i.toString(16).padStart(10, "0")}`, ok: i % 2 === 0 }));
  await writeFile(eventsFile, lines.join("\n") + "\n", "utf8");

  const harness = await openService({
    poolRead: async () => [],
    statsStore: createInMemoryStatsStore(),
    sessionFile: false,
    settingsFile: join(dir, "pool-settings.json"),
    eventsFile,
    startSweep: null,
  });
  try {
    const data = await harness.api("logs?limit=5");
    assert.equal(data.events.length, 5);
    assert.equal(data.events[4].slot, "s000000000b");
    assert.ok(!JSON.stringify(data).includes("@"));
  } finally {
    await harness.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("GUI logs endpoint tolerates a missing log file", async () => {
  const dir = await tempDir("gui-logs-missing");
  const harness = await openService({
    poolRead: async () => [],
    statsStore: createInMemoryStatsStore(),
    sessionFile: false,
    settingsFile: join(dir, "pool-settings.json"),
    eventsFile: join(dir, "does-not-exist.jsonl"),
    startSweep: null,
  });
  try {
    const data = await harness.api("logs");
    assert.deepEqual(data.events, []);
  } finally {
    await harness.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("GUI sweep endpoint runs one pass over the pool", async () => {
  const dir = await tempDir("gui-sweep");
  let probed = 0;
  const harness = await openService({
    poolRead: async () => [{ email: "a@example.com", accessToken: "", password: "p", totp: "t" }],
    statsStore: createInMemoryStatsStore(),
    sessionFile: false,
    settingsFile: join(dir, "pool-settings.json"),
    eventsFile: join(dir, "pool-events.jsonl"),
    probeQuota: async () => { probed++; return { ok: true, imageQuota: 7, rateLimited: false }; },
    startSweep: ({ probe, record }) => ({
      isRunning: () => false,
      stop() {},
      runNow: () => runQuotaSweep({
        poolRead: async () => [{ email: "a@example.com" }],
        probe,
        record,
      }),
    }),
  });
  try {
    const summary = await harness.api("sweep/run", {});
    assert.equal(summary.checked, 1);
    assert.equal(probed, 1);
  } finally {
    await harness.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("roundRobin rotates starting accounts even when a preferredSlot is pinned", () => {
  const accounts = [
    { email: "one@example.com" },
    { email: "two@example.com" },
    { email: "three@example.com" },
  ];
  const preferredSlot = accountSlotTag("one@example.com");
  const firsts = new Set();
  for (let i = 0; i < 3; i++) {
    const ordered = rotateAccountsForTest(accounts, null, {
      strategy: "roundRobin",
      skipRateLimited: true,
      preferredSlot,
      respectPreferredSlot: true,
    });
    firsts.add(ordered[0].email);
  }
  assert.equal(firsts.size, 3, "roundRobin must rotate past the pinned preferred slot");
});

test("quota sweep reads quotaCheckedAt from pool stats and allows staleAfterMinutes=0 to force check", async () => {
  const statsStore = createInMemoryStatsStore();
  await recordQuotaCheck(
    { email: "fresh@example.com", quota: 8, rateLimited: false },
    { statsStore },
  );
  const rows = [{ email: "fresh@example.com" }, { email: "unchecked@example.com" }];

  const skippedRun = [];
  const summary1 = await runQuotaSweep({
    poolRead: async () => rows,
    staleAfterMinutes: 120,
    statsTarget: { statsStore },
    probe: async (row) => {
      skippedRun.push(row.email);
      return { ok: true, imageQuota: 5, rateLimited: false };
    },
    record: async () => {},
  });
  assert.deepEqual(skippedRun, ["unchecked@example.com"]);
  assert.equal(summary1.skipped, 1);
  assert.equal(summary1.checked, 1);

  const forcedRun = [];
  const summary2 = await runQuotaSweep({
    poolRead: async () => rows,
    staleAfterMinutes: 0,
    statsTarget: { statsStore },
    probe: async (row) => {
      forcedRun.push(row.email);
      return { ok: true, imageQuota: 5, rateLimited: false };
    },
    record: async () => {},
  });
  assert.deepEqual(forcedRun.sort(), ["fresh@example.com", "unchecked@example.com"]);
  assert.equal(summary2.skipped, 0);
  assert.equal(summary2.checked, 2);
});

test("runQuotaSweep immediately re-checks expired rate-limited accounts even inside staleAfterMinutes", async () => {
  const nowMs = Date.now();
  const statsStore = createInMemoryStatsStore();
  // Both checked 10 minutes ago (within staleAfterMinutes=120):
  // - healthy@example.com has quota > 0 -> should be skipped
  // - expired@example.com has quota=0 and limitedUntil 1 minute ago -> must be re-checked!
  await recordQuotaCheck(
    { email: "healthy@example.com", quota: 8, hasImageLimit: true, planType: "free" },
    { statsStore },
  );
  await recordQuotaCheck(
    {
      email: "expired@example.com",
      quota: 0,
      hasImageLimit: true,
      planType: "free",
      restoreAt: new Date(nowMs - 60_000).toISOString(),
    },
    { statsStore },
  );
  const probed = [];
  const accessToken = `fixture.${Buffer.from(JSON.stringify({ exp: nowMs / 1000 + 3600 })).toString("base64url")}.fixture`;
  const tenMinsAgo = new Date(nowMs - 10 * 60_000).toISOString();
  const summary = await runQuotaSweep({
    poolRead: async () => [
      { email: "healthy@example.com", quotaCheckedAt: tenMinsAgo, accessToken },
      { email: "expired@example.com", quotaCheckedAt: tenMinsAgo, accessToken },
    ],
    nowMs,
    staleAfterMinutes: 120,
    statsTarget: { statsStore },
    probe: async (row) => {
      probed.push(row.email);
      return { ok: true, imageQuota: 15, rateLimited: false };
    },
    record: async () => {},
  });

  assert.deepEqual(probed, ["expired@example.com"]);
  assert.equal(summary.checked, 1);
  assert.equal(summary.skipped, 1);
  assert.equal(summary.ok, 1);
});

test("startQuotaSweep runNow tracks running state, clears previous timer, and honours stop()", async () => {
  let cleared = 0;
  let releaseProbe;
  const controller = startQuotaSweep({
    readSettings: async () => ({
      rotation: {},
      sweep: { enabled: true, intervalMinutes: 30, staleAfterMinutes: 60, pauseDuringImport: true },
    }),
    poolRead: async () => [{ email: "a@example.com" }, { email: "b@example.com" }],
    probe: async (_row, { signal }) => {
      await new Promise((resolve) => {
        releaseProbe = resolve;
        signal?.addEventListener("abort", resolve, { once: true });
      });
      return { ok: true, imageQuota: 4, rateLimited: false };
    },
    record: async () => {},
    setTimer: (_fn, _ms) => ({ id: Math.random(), unref() {} }),
    clearTimer: () => { cleared++; },
    initialDelayMs: 60_000,
  });

  const runPromise = controller.runNow();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(controller.isRunning(), true);

  // Overlapping runNow is rejected cleanly without double-running.
  const overlapping = await controller.runNow();
  assert.equal(overlapping.aborted, true);

  // stop() aborts the in-flight manual sweep cleanly.
  controller.stop();
  const result = await runPromise;
  assert.equal(controller.isRunning(), false);
  assert.equal(result.aborted, true);
  assert.ok(cleared >= 1);
});

test("sticky proxy pool pins accounts deterministically and validates proxy settings input", () => {
  const settings = mergeSettings(null, {
    proxy: {
      defaultProxy: "http://127.0.0.1:7890",
      proxyPool: ["http://10.0.0.1:8080", "http://10.0.0.2:8080", "http://10.0.0.3:8080"],
      stickyBySlot: true,
    },
  });
  const p1 = resolveAccountProxy(settings, "alice@example.com");
  const p2 = resolveAccountProxy(settings, "alice@example.com");
  assert.equal(p1, p2);
  assert.ok(settings.proxy.proxyPool.includes(p1));
  assert.equal(resolveAccountProxy(settings, "alice@example.com", "http://127.0.0.1:9999"), "http://127.0.0.1:9999");

  const fallbackSettings = mergeSettings(null, { proxy: { defaultProxy: "http://127.0.0.1:7890", proxyPool: [] } });
  assert.equal(resolveAccountProxy(fallbackSettings, "alice@example.com"), "http://127.0.0.1:7890");

  assert.ok(validateProxySettingsInput({ defaultProxy: "http://127.0.0.1:7890" }).ok);
  assert.ok(validateProxySettingsInput({ defaultProxy: "http://user:pass@127.0.0.1:7890" }).error);
  assert.ok(validateProxySettingsInput({ proxyPool: ["not-a-url"] }).error);
});

test("quota sweep staggered auto-renewal renews soonest-expiring accounts up to maxRenewPerSweep", async () => {
  const mkJwt = (offsetSec) => [
    Buffer.from(JSON.stringify({ alg: "RS256" })).toString("base64url"),
    Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + offsetSec })).toString("base64url"),
    "sig",
  ].join(".");
  const soon1 = { email: "soon1@example.com", password: "p", totp: "JBSWY3DPEHPK3PXP", accessToken: mkJwt(3600) };
  const soon2 = { email: "soon2@example.com", password: "p", totp: "JBSWY3DPEHPK3PXP", accessToken: mkJwt(7200) };
  const soon3 = { email: "soon3@example.com", password: "p", totp: "JBSWY3DPEHPK3PXP", accessToken: mkJwt(10800) };
  const far = { email: "far@example.com", password: "p", totp: "JBSWY3DPEHPK3PXP", accessToken: mkJwt(72 * 3600) };
  const banned = { email: "banned@example.com", password: "p", totp: "JBSWY3DPEHPK3PXP", accessToken: mkJwt(1800) };
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email: banned.email, error: "账号已被 OpenAI 封禁/停用（account_deactivated）", httpStatus: 401 }, { statsStore: store });

  assert.equal(isAccountExpiringSoon(soon1, { renewBeforeHours: 24 }), true);
  assert.equal(isAccountExpiringSoon(far, { renewBeforeHours: 24 }), false);

  const renewed = [];
  const probed = [];
  let onRenewedCalls = 0;
  const summary = await runQuotaSweep({
    poolRead: async () => [soon3, far, banned, soon1, soon2],
    statsTarget: { statsStore: store },
    autoRenewEnabled: true,
    renewBeforeHours: 24,
    maxRenewPerSweep: 2,
    onRenewed: async () => { onRenewedCalls++; },
    renew: async (row) => {
      renewed.push(row.email);
      return { ok: true, status: "renewed", renewed: true, quotaOk: true, imageQuota: 20 };
    },
    probe: async (row) => {
      probed.push(row.email);
      return { ok: true, imageQuota: 10, rateLimited: false };
    },
    record: async () => {},
  });
  assert.deepEqual(renewed, ["soon1@example.com", "soon2@example.com"]);
  assert.equal(onRenewedCalls, 1);
  assert.equal(summary.renewed, 2);
  assert.ok(!probed.includes("soon1@example.com"));
  assert.ok(!probed.includes("banned@example.com"));
  assert.ok(probed.includes("far@example.com"));
});

test("readErrorBreakdown aggregates failure codes and average latency without leaking secrets", async () => {
  const dir = await tempDir("err-breakdown");
  const eventsFile = join(dir, "pool-events.jsonl");
  try {
    const lines = [
      { event: "image_call", t: "2026-12-04T08:00:00.000Z", slot: "s1111111111", ok: true, status: 200, durationMs: 12000 },
      { event: "image_call", t: "2026-12-04T08:01:00.000Z", slot: "s2222222222", ok: false, status: 504, code: "worker_timeout", durationMs: 18000 },
      { event: "image_call", t: "2026-12-04T08:02:00.000Z", slot: "s3333333333", ok: false, status: 504, code: "worker_timeout", durationMs: 24000 },
      { event: "image_call", t: "2026-12-04T08:03:00.000Z", slot: "s4444444444", ok: false, status: 403, code: "account_deactivated", durationMs: 0 },
    ].map((e) => JSON.stringify(e)).join("\n") + "\n";
    await writeFile(eventsFile, lines, "utf8");
    const eb = await readErrorBreakdown({ eventsFile });
    assert.equal(eb.totalCalls, 4);
    assert.equal(eb.successCalls, 1);
    assert.equal(eb.failedCalls, 3);
    assert.equal(eb.avgDurationMs, 13500);
    assert.equal(eb.byCode[0].code, "worker_timeout");
    assert.equal(eb.byCode[0].label, "生图进程等待超时");
    assert.ok(eb.byCode[0].detail.length > 0);
    assert.equal(eb.byCode[0].count, 2);
    assert.equal(eb.byCode[1].code, "account_deactivated");
    assert.equal(eb.byCode[1].label, "账号已被官方停用");
    assert.equal(eb.byCode[1].count, 1);

    assert.equal(describeFailureReason("timeout", 504).label, "等待出图超时");
    assert.equal(describeFailureReason("stream_timeout", 504).label, "响应流卡死超时");
    assert.equal(describeFailureReason("http_502", 502).label, "上游网关异常");
    assert.equal(describeFailureReason("http_400", 400).label, "请求被上游拒绝");
    assert.equal(describeFailureReason("http_504", 504).label, "上游网关超时");
    assert.equal(describeFailureReason("http_418", 418).label, "上游返回 HTTP 418");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("weighted health-score routing softly deprioritizes accounts with high historical failure rate", () => {
  const highFail = { email: "flaky@example.com" };
  const healthy = { email: "steady@example.com" };
  const stats = {
    accounts: {
      [accountSlotTag(highFail.email)]: { imageQuota: 10, successCalls: 4, failCalls: 10, quotaCheckedAt: new Date().toISOString() },
      [accountSlotTag(healthy.email)]: { imageQuota: 10, successCalls: 18, failCalls: 1, quotaCheckedAt: new Date().toISOString() },
    },
  };
  const ordered = rotateAccountsForTest([highFail, healthy], stats, {
    strategy: "quotaFirst",
    skipRateLimited: true,
    respectPreferredSlot: false,
    prioritySlots: [],
  });
  assert.equal(ordered[0].email, "steady@example.com");
  assert.equal(ordered[1].email, "flaky@example.com");
});

test("encrypted proxy-vault stores auth/SOCKS5 proxies safely and rehydrates masked UI edits", async () => {
  const dir = await tempDir("proxy-vault");
  try {
    const written = await writeProxyVault({
      defaultProxy: "http://alice:p4ssw0rd@proxy.example.com:8080",
      proxyPool: ["socks5h://bob:s3cret@10.0.0.1:1080", "socks5://carol:k3y@10.0.0.2:1080"],
      stickyBySlot: true,
    }, { root: dir });
    assert.equal(written.proxyPool.length, 2);

    // Ciphertext file on disk must never contain plaintext credentials
    const rawOnDisk = await readFile(join(dir, "proxy-vault.enc.json"), "utf8");
    assert.ok(!rawOnDisk.includes("p4ssw0rd"));
    assert.ok(!rawOnDisk.includes("s3cret"));
    assert.ok(!rawOnDisk.includes("proxy.example.com"));

    // Round-trip decryption
    const loaded = await readProxyVault({ root: dir });
    assert.equal(loaded.defaultProxy, "http://alice:p4ssw0rd@proxy.example.com:8080");
    assert.deepEqual(loaded.proxyPool, ["socks5h://bob:s3cret@10.0.0.1:1080", "socks5://carol:k3y@10.0.0.2:1080"]);

    // Masked UI echo rehydrates real credentials without clobbering
    const maskedDefault = maskProxyUrl(loaded.defaultProxy);
    const maskedPool = loaded.proxyPool.map(maskProxyUrl);
    assert.equal(maskedDefault, "http://alice:***@proxy.example.com:8080");
    const merged = mergeProxyPatchWithVault(loaded, {
      defaultProxy: maskedDefault,
      proxyPool: [...maskedPool, "http://10.0.0.3:8080"],
      stickyBySlot: true,
    });
    assert.equal(merged.defaultProxy, "http://alice:p4ssw0rd@proxy.example.com:8080");
    assert.equal(merged.proxyPool[0], "socks5h://bob:s3cret@10.0.0.1:1080");
    assert.equal(merged.proxyPool[2], "http://10.0.0.3:8080");

    // Sticky resolution
    const p1 = resolveVaultAccountProxy(loaded, null, "user@example.com");
    const p2 = resolveVaultAccountProxy(loaded, null, "user@example.com");
    assert.equal(p1, p2);
    assert.ok(loaded.proxyPool.includes(p1));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("pool-alerts formats platform payloads, enforces low-water thresholds, and throttles cooldown", async () => {
  resetAlertCooldownForTest();
  assert.equal(formatWebhookPayload("https://open.feishu.cn/open-apis/bot/v2/hook/abc", "T", ["L1"]).msg_type, "text");
  assert.equal(formatWebhookPayload("https://oapi.dingtalk.com/robot/send?access_token=1", "T", ["L1"]).msgtype, "text");
  assert.ok(formatWebhookPayload("https://discord.com/api/webhooks/1/2", "T", ["L1"]).content.includes("T"));

  const sentBodies = [];
  const fetcher = async (_url, opts) => {
    sentBodies.push(JSON.parse(opts.body));
    return { ok: true, status: 200 };
  };
  const cfg = {
    alerts: {
      enabled: true,
      webhookUrl: "https://open.feishu.cn/open-apis/bot/v2/hook/test",
      minActiveAccounts: 10,
      minTotalQuota: 100,
      alertOnDeactivated: true,
      cooldownMinutes: 60,
    },
  };

  // Healthy -> skipped
  const healthy = await evaluateAndSendAlert({
    settings: cfg,
    quotaStats: { total: 20, active: 20, limited: 0, needsRenew: 0, totalQuota: 300, deactivated: 0 },
    fetcher,
    nowMs: 1_000_000,
  });
  assert.equal(healthy.sent, false);
  assert.equal(healthy.reason, "healthy");

  // Low water -> sent once, then suppressed during cooldown
  const low1 = await evaluateAndSendAlert({
    settings: cfg,
    quotaStats: { total: 20, active: 5, limited: 15, needsRenew: 0, totalQuota: 40, deactivated: 1 },
    fetcher,
    nowMs: 1_000_000,
  });
  assert.equal(low1.sent, true);
  assert.equal(sentBodies.length, 1);

  const low2 = await evaluateAndSendAlert({
    settings: cfg,
    quotaStats: { total: 20, active: 5, limited: 15, needsRenew: 0, totalQuota: 40, deactivated: 1 },
    fetcher,
    nowMs: 1_000_000 + 60_000,
  });
  assert.equal(low2.sent, false);
  assert.equal(low2.reason, "cooldown");

  // After cooldown -> sent again
  const low3 = await evaluateAndSendAlert({
    settings: cfg,
    quotaStats: { total: 20, active: 5, limited: 15, needsRenew: 0, totalQuota: 40, deactivated: 0 },
    fetcher,
    nowMs: 1_000_000 + 61 * 60_000,
  });
  assert.equal(low3.sent, true);
  assert.equal(sentBodies.length, 2);
});

test("sliding window recentOutcomes lets recovered accounts outrank recently failing ones", () => {
  const recovered = { email: "recovered@example.com" };
  const newlyFlaky = { email: "newflaky@example.com" };
  const stats = {
    accounts: {
      // Old historical failures (failCalls=10), but recent 5 calls all succeeded -> recovered!
      [accountSlotTag(recovered.email)]: {
        imageQuota: 10, successCalls: 5, failCalls: 10, recentOutcomes: [1, 1, 1, 1, 1],
        quotaCheckedAt: new Date().toISOString(),
      },
      // Old historical successes, but recent 5 calls mostly failed -> deprioritized!
      [accountSlotTag(newlyFlaky.email)]: {
        imageQuota: 10, successCalls: 20, failCalls: 4, recentOutcomes: [0, 0, 0, 1, 0],
        quotaCheckedAt: new Date().toISOString(),
      },
    },
  };
  const ordered = rotateAccountsForTest([newlyFlaky, recovered], stats, {
    strategy: "quotaFirst",
    skipRateLimited: true,
    respectPreferredSlot: false,
    prioritySlots: [],
  });
  assert.equal(ordered[0].email, "recovered@example.com");
  assert.equal(ordered[1].email, "newflaky@example.com");
});

test("group-commit pool-stats disk writes preserve all concurrent updates and resetCallStats clears counters", async () => {
  const dir = await tempDir("stats-group-commit");
  const statsFile = join(dir, "pool-stats.json");
  try {
    await recordQuotaCheck({ email: "a@example.com", quota: 25 }, { statsFile });
    await Promise.all(Array.from({ length: 10 }, () =>
      recordImageCall({ email: "a@example.com", success: true }, { statsFile }),
    ));
    const after = await readPoolStats({ statsFile });
    const rec = after.accounts[accountSlotTag("a@example.com")];
    assert.equal(rec.successCalls, 10);
    assert.equal(rec.recentOutcomes.length, 10);
    assert.equal(rec.imageQuota, 15);

    await resetCallStats({ all: true }, { statsFile });
    const cleared = await readPoolStats({ statsFile });
    const rec2 = cleared.accounts[accountSlotTag("a@example.com")];
    assert.equal(rec2.successCalls, 0);
    assert.equal(rec2.failCalls, 0);
    assert.deepEqual(rec2.recentOutcomes, []);
    assert.equal(rec2.imageQuota, 15, "quota must be preserved when resetting call stats");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("lock-free cached listPool stays immediately coherent across upsertPool and removePool", async () => {
  const dir = await tempDir("vault-cache");
  try {
    assert.deepEqual(await listPool({ root: dir }), []);
    await upsertPool({ email: "u1@example.com", password: "p", totp: "JBSWY3DPEHPK3PXP", accessToken: "t1" }, { root: dir });
    const r1 = await listPool({ root: dir });
    const r2 = await listPool({ root: dir });
    assert.equal(r1.length, 1);
    assert.equal(r2[0].accessToken, "t1");
    await upsertPool({ email: "u1@example.com", password: "p", totp: "JBSWY3DPEHPK3PXP", accessToken: "t2" }, { root: dir });
    const r3 = await listPool({ root: dir });
    assert.equal(r3[0].accessToken, "t2");
    await removePool("u1@example.com", { root: dir });
    assert.deepEqual(await listPool({ root: dir }), []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("proxy circuit breaker trips after 3 failures, fails over to healthy pool proxy, and recovers", async () => {
  resetProxyHealthForTest();
  const p1 = "http://user1:secret1@10.0.0.1:8080";
  const p2 = "http://user2:secret2@10.0.0.2:8080";
  const vault = { defaultProxy: "", proxyPool: [p1, p2], stickyBySlot: true };
  try {
    const email = "breaker-test@example.com";
    const initial = resolveVaultAccountProxy(vault, null, email);
    const other = initial === p1 ? p2 : p1;
    const now = Date.now();

    // 2 failures do not trip yet
    recordProxyOutcome(initial, false, now);
    recordProxyOutcome(initial, false, now + 100);
    assert.equal(isProxyCoolingDown(initial, now + 200), false);
    assert.equal(resolveVaultAccountProxy(vault, null, email, "", now + 200), initial);

    // 3rd consecutive failure trips 5-minute circuit breaker -> fails over to other healthy proxy
    recordProxyOutcome(initial, false, now + 300);
    assert.equal(isProxyCoolingDown(initial, now + 400), true);
    assert.equal(resolveVaultAccountProxy(vault, null, email, "", now + 400), other);

    // After 5 min cooldown expires -> healthy again
    assert.equal(isProxyCoolingDown(initial, now + 5 * 60_000 + 400), false);

    // Recording a success immediately clears cooldown
    recordProxyOutcome(initial, true, now + 2000);
    assert.equal(isProxyCoolingDown(initial, now + 2000), false);

    // testProxyEndpoints masks credentials and reports status + latency
    const probeResults = await testProxyEndpoints([p1, p2], {
      fetcher: async (_url, opts) => {
        if (opts?.proxy === p1) return new Response("ok", { status: 200 });
        throw new Error("ECONNREFUSED secret2");
      },
    });
    assert.equal(probeResults.length, 2);
    assert.equal(probeResults[0].ok, true);
    assert.equal(probeResults[0].proxy, "http://user1:***@10.0.0.1:8080");
    assert.equal(probeResults[1].ok, false);
    assert.ok(!JSON.stringify(probeResults).includes("secret1"));
    assert.ok(!JSON.stringify(probeResults).includes("secret2"));
  } finally {
    resetProxyHealthForTest();
  }
});

test("encrypted backup round-trips accounts, proxies, and settings without leaking plaintext", () => {
  assert.ok(validateBackupPassphrase("short").error);
  const raw = exportEncryptedBackup({
    accounts: [
      { email: "Alice@Example.com", password: "pw-super-secret", totp: "JBSWY3DPEHPK3PXP", accessToken: "tok-123" },
    ],
    proxyVault: {
      defaultProxy: "socks5h://u:proxy-secret@10.0.0.1:1080",
      proxyPool: ["http://10.0.0.2:8080"],
      stickyBySlot: true,
    },
    settings: { rotation: { strategy: "quotaFirst" } },
    passphrase: "my-strong-passphrase",
  });
  assert.ok(!raw.includes("pw-super-secret"));
  assert.ok(!raw.includes("proxy-secret"));
  assert.ok(!raw.includes("tok-123"));
  assert.ok(!raw.includes("alice@example.com"));

  assert.throws(() => parseEncryptedBackup(raw, "wrong-passphrase"), /解密失败/);
  assert.throws(() => parseEncryptedBackup(raw, "short"), /至少需要/);

  const restored = parseEncryptedBackup(raw, "my-strong-passphrase");
  assert.equal(restored.accounts.length, 1);
  assert.equal(restored.accounts[0].email, "alice@example.com");
  assert.equal(restored.accounts[0].password, "pw-super-secret");
  assert.equal(restored.proxyVault.defaultProxy, "socks5h://u:proxy-secret@10.0.0.1:1080");
  assert.equal(restored.settings.rotation.strategy, "quotaFirst");
});

test("unified appendPoolEvent and publicPoolEvent support text_call and expanded codes without secrets", async () => {
  const dir = await tempDir("pool-event-unified");
  const file = join(dir, "pool-events.jsonl");
  try {
    const pub = publicPoolEvent({
      t: "2026-12-05T08:00:00.000Z",
      event: "text_call",
      slot: "s0123456789",
      ok: false,
      status: 502,
      code: "proxy_error",
      durationMs: 123,
      email: "secret@example.com",
    });
    assert.equal(pub.event, "text_call");
    assert.equal(pub.code, "proxy_error");
    assert.equal(pub.email, undefined);

    await Promise.all([
      appendPoolEvent({ event: "text_call", ok: true, status: 200, slot: "s1111111111" }, { file }),
      appendPoolEvent({ event: "image_call", ok: false, status: 499, code: "cancelled", slot: "s2222222222" }, { file }),
    ]);
    const lines = (await readFile(file, "utf8")).trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(lines.length, 2);
    assert.deepEqual(lines.map((l) => l.event).sort(), ["image_call", "text_call"]);
    assert.equal(lines.find((l) => l.event === "image_call").code, "cancelled");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// --- helpers -------------------------------------------------------------
