import assert from "node:assert/strict";
import { test } from "node:test";
import { createGuiService, GUI_PORT } from "../lib/gui-service.mjs";
import { createInMemoryStatsStore, recordImageCall, recordQuotaCheck } from "../lib/pool-stats.mjs";
import { accountSlotTag, formatAccountSlotLabel } from "../lib/pool-connection.mjs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GPTFreeGuiPlugin } from "../index.mjs";

const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const future = () => [
  Buffer.from('{"alg":"RS256"}').toString("base64url"),
  Buffer.from(JSON.stringify({ exp: Math.floor(Date.now()/1000) + 3600 })).toString("base64url"),
  "signature",
].join(".");

async function harness(options = {}) {
  const service = createGuiService({ port: 0, ...options });
  const addr = await service.listen();
  const base = "http://127.0.0.1:" + addr.port + "/";
  const entry = await fetch(base + "ui");
  assert.equal(entry.status, 200);
  const html = await entry.text();
  const token = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
  assert(token, "server creates an unpredictable page-session capability");
  const api = async (route, body, { bearer = token, origin = "null", contentType = true } = {}) => {
    const headers = { Origin: origin, "X-GPTFree-Session": bearer };
    if (body !== undefined && contentType) headers["Content-Type"] = "application/json";
    const r = await fetch(base + "api/" + route, {
      method: body === undefined ? "GET" : "POST", headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: r.status, json: await r.json() };
  };
  return { service, base, html, token, api, close: async () => service.close() };
}

test("Magpie GUI manifest points to a real page, provider menu action and a loopback service", async () => {
  const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.magpie.name, "GPT号池");
  assert.equal(pkg.magpie.page.title, "GPT号池");
  assert.equal(pkg.magpie.page.titles.zh, "GPT号池");
  assert.equal(pkg.magpie.page.file, "gui/entry.html");
  assert.equal(pkg.magpie.page.service.port, GUI_PORT);
  assert.equal(pkg.magpie.actions[0].id, "batch-import");
  assert.equal(pkg.magpie.actions[0].menu, "provider");
  assert.equal(pkg.magpie.actions[0].titles.zh, "打开 GPT号池");
  assert(pkg.files.includes("gui"));
  assert.equal(typeof GPTFreeGuiPlugin, "function");
  const page = await readFile(new URL("../gui/entry.html", import.meta.url), "utf8");
  const entry = await readFile(new URL("../gui/entry.js", import.meta.url), "utf8");
  assert(page.includes("GPT号池"));
  assert(page.includes("_magpie/bridge.js"));
  assert(entry.includes("magpie.service"));
  assert(entry.includes("location.replace"));
});

test("GUI serves a real page with editable TXT-to-textarea flow and no secrets or storage", async () => {
  const h = await harness();
  try {
    assert(h.html.includes("GPT号池"));
    assert(h.html.includes("批量导入账号"));
    assert(h.html.includes("导入并授权入池"));
    assert(h.html.includes("skipInvalid"));
    assert(h.html.includes("proxyInput"));
    assert(h.html.includes("clearPaste"));
    assert(h.html.includes("refreshAllPool"));
    assert(h.html.includes("syncProviders"));
    assert(!h.html.includes(seed));
    assert(h.html.includes("gptfree-session"));
    const asset = await fetch(h.base + "assets/app.js");
    assert.equal(asset.status, 200);
    const app = await asset.text();
    assert(app.includes("fileInput"));
    assert(app.includes("pasteAccounts"));
    assert(app.includes("checkPaste"));
    assert(app.includes('$("pasteAccounts").value = text'));
    assert(!app.includes('$("pasteAccounts").value = ""') || app.includes("clearPaste"));
    assert(app.includes("accounts/refresh"));
    assert(app.includes("syncProviders"));
    assert(app.includes('api("draft")'));
    assert(app.includes('api("sync"'));
    assert(!h.html.includes("localStorage"));
    assert(!app.includes("localStorage"));
  } finally { await h.close(); }
});

test("TXT upload parses 3 and 5-col formats with masked rows, not passwords, TOTP or Token", async () => {
  const h = await harness();
  const jwt = future();
  const secretLink = "https://mail.example.store/verysecret123";
  const txt = [
    `user1@example.com----supersecret1----${seed}`,
    `user2@example.com---supersecret2---${seed}---${secretLink}`,
    `user3@example.com----supersecret3----${seed}----${jwt}`,
    `user4@example.com----supersecret4----${seed}----${jwt}----rt_never_leaked`,
    `USER1@example.com----other-secret----${seed}`,
  ].join("\n");
  try {
    const { status, json } = await h.api("preview", { text: txt });
    assert.equal(status, 200);
    assert.equal(json.count, 4);
    assert.equal(json.duplicates, 1);
    assert.deepEqual(json.rows.map((row) => row.format), ["standard", "mail_link", "access_token", "access_token"]);
    assert.equal(json.rows[2].tokenState, "unexpired_unverified");
    for (const value of [seed, jwt, secretLink, "supersecret", "user3@example.com", "rt_never_leaked"])
      assert(!JSON.stringify(json).includes(value), "secret included: " + value.slice(0, 4));
  } finally { await h.close(); }
});

test("GUI requires its page capability and Origin null to reach sensitive endpoints", async () => {
  const h = await harness();
  try {
    assert.equal((await h.api("accounts", undefined, { bearer: "0".repeat(64) })).status, 403);
    assert.equal((await h.api("accounts", undefined, { origin: "https://attacker.test" })).status, 403);
    assert.equal((await h.api("accounts/refresh", { all: true }, { bearer: "0".repeat(64) })).status, 403);
    assert.equal((await h.api("accounts/refresh", { all: true }, { origin: "https://attacker.test" })).status, 403);
    assert.equal((await h.api("preview", { text: "test@example.com----pass" }, { origin: "https://attacker.test" })).status, 403);
    assert.equal((await h.api("preview", { text: "test@example.com----pass" }, { contentType: false })).status, 403);
    const invalid = await h.api("start", { mode: "pool", consent: true });
    assert.equal(invalid.status, 410);
    const preflight = await fetch(h.base + "api/preview", {
      method: "OPTIONS",
      headers: { Origin: "null", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "X-GPTFree-Session, Content-Type" },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get("access-control-allow-origin"), "null");
  } finally { await h.close(); }
});

test("GUI rejects strict validation errors unless skipInvalid is opted in and validates proxy", async () => {
  let seenArgs;
  const h = await harness({
    batch: async (args) => {
      seenArgs = args;
      args.onProgress({ state: "added", line: 2, email: "us***@example.com" });
      return { total: 1, added: 1, reused: 0, failed: [], duplicates: 0, invalid: [{ line: 1, reason: "bad" }] };
    },
  });
  try {
    const txt = `bad-email----pw----${seed}\nuser@example.com----pw----${seed}`;
    const preview = await h.api("preview", { text: txt });
    assert.equal(preview.status, 200);
    assert.equal(preview.json.errors.length, 1);
    assert.equal((await h.api("start", { mode: "pool", consent: true })).status, 422);
    assert.equal((await h.api("start", { mode: "pool", consent: true, skipInvalid: true, proxy: "http://u:p@127.0.0.1:7890" })).status, 400);
    const skipped = await h.api("start", { mode: "pool", consent: true, skipInvalid: true, proxy: "http://127.0.0.1:7890" });
    assert.equal(skipped.status, 202);
    for (let i = 0; i < 20; i++) {
      const st = (await h.api("status")).json;
      if (st.state === "completed") break;
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.equal(seenArgs.skipInvalid, true);
    assert.equal(seenArgs.proxy, "http://127.0.0.1:7890");
    const fixed = await h.api("preview", { text: `user@example.com----pw----${seed}` });
    assert.equal(fixed.status, 200);
    assert.equal((await h.api("start", { mode: "pool", consent: false })).status, 403);
  } finally { await h.close(); }
});

test("GUI starts a background batch, polls progress and never writes raw TXT to HTML response", async () => {
  let requestMode, seenRaw, runs = 0;
  const h = await harness({
    batch: async (args) => {
      runs++;
      requestMode = args.mode;
      seenRaw = await args.read();
      args.onProgress({ state: "authorizing", line: 1, email: "us***@example.com" });
      args.onProgress({ state: "token_reused", line: 1, email: "us***@example.com" });
      return { total: 1, added: 1, reused: 1, failed: [], duplicates: 0 };
    },
    poolRead: async () => [],
  });
  try {
    const txt = `user@example.com----super-secret-password----${seed}----${future()}`;
    await h.api("preview", { text: txt });
    const started = await h.api("start", { mode: "pool", consent: true });
    assert.equal(started.status, 202);
    assert.equal(started.json.state, "running");
    let state;
    for (let i = 0; i < 20; i++) {
      state = (await h.api("status")).json;
      if (state.state === "completed") break;
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(state.state, "completed");
    assert.equal(state.result.added, 1);
    assert.equal(state.result.reused, 1);
    assert.equal(state.events.at(-1).state, "token_reused");
    assert.equal(runs, 1);
    assert.equal(requestMode, "pool");
    assert.equal(seenRaw, txt);
    for (const value of ["super-secret-password", seed, future().slice(0, 10)]) {
      assert(!JSON.stringify(state).includes(value));
      assert(!JSON.stringify(started.json).includes(value));
    }
  } finally { await h.close(); }
});

test("GUI cancel aborts an import without disclosing sensitive data", async () => {
  let observedAbort = false;
  const h = await harness({
    batch: async (args) => {
      await new Promise((resolve) => {
        if (args.signal.aborted) { observedAbort = true; resolve(); return; }
        args.signal.addEventListener("abort", () => { observedAbort = true; resolve(); }, { once: true });
      });
      throw new Error("token: sensitive error must not leak");
    },
  });
  try {
    await h.api("preview", { text: `user@example.com----secret----${seed}` });
    assert.equal((await h.api("start", { mode: "pool", consent: true })).status, 202);
    assert.equal((await h.api("cancel", {})).status, 200);
    let state;
    for (let i = 0; i < 20; i++) {
      state = (await h.api("status")).json;
      if (state.state === "canceled") break;
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(observedAbort, true);
    assert.equal(state.state, "canceled");
    assert(!JSON.stringify(state).includes("sensitive"));
  } finally { await h.close(); }
});

test("GUI lists, refreshes and removes accounts using opaque ids, not raw emails or tokens", async () => {
  const records = [
    { email: "alice@example.com", accessToken: future(), totp: seed, password: "s" },
    { email: "bob@example.com", accessToken: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJleHAiOjF9.sig", totp: seed, password: "s2" },
  ];
  let removed;
  let syncCalls = 0;
  const h = await harness({
    poolRead: async () => records,
    poolRemove: async (email) => { removed = email; },
    onPoolChange: async () => { syncCalls++; return { connected: true }; },
    refreshAccount: async (row, opts) => {
      assert.equal(opts.proxy, "http://127.0.0.1:7890");
      if (row.email === "alice@example.com") return { ok: true, status: "valid", renewed: false, tokenState: "unexpired_unverified" };
      return { ok: true, status: "renewed", renewed: true, tokenState: "unexpired_unverified" };
    },
  });
  try {
    const listed = await h.api("accounts");
    assert.equal(listed.status, 200);
    assert.equal(listed.json.total, 2);
    assert.deepEqual(listed.json.summary, { total: 2, valid: 1, needsRenew: 1 });
    assert.equal(listed.json.accounts[0].email, "al***@example.com");
    assert.equal(listed.json.accounts[0].slotLabel, formatAccountSlotLabel("alice@example.com"));
    assert.equal(listed.json.accounts[0].slotTag, accountSlotTag("alice@example.com"));
    assert.equal(listed.json.accounts[0].tokenState, "unexpired_unverified");
    assert.equal(listed.json.accounts[1].tokenState, "expired");
    const opaque = listed.json.accounts[0].id;
    assert.match(opaque, /^[a-f0-9]{32}$/);
    assert(!JSON.stringify(listed.json).includes("alice@example.com"));
    assert(!JSON.stringify(listed.json).includes(records[0].accessToken));

    const refreshed = await h.api("accounts/refresh", { all: true, proxy: "http://127.0.0.1:7890" });
    assert.equal(refreshed.status, 200);
    assert.equal(refreshed.json.valid, 1);
    assert.equal(refreshed.json.renewed, 1);
    assert.equal(refreshed.json.failed, 0);
    assert.equal(syncCalls, 1);
    assert(!JSON.stringify(refreshed.json).includes("alice@example.com"));
    assert(!JSON.stringify(refreshed.json).includes("bob@example.com"));

    assert.equal((await h.api("accounts/refresh", { id: opaque, proxy: "socks5://bad" })).status, 400);
    assert.equal((await h.api("remove", { id: opaque })).status, 200);
    assert.equal(removed, "alice@example.com");
    assert.equal((await h.api("remove", { id: opaque })).status, 404);
  } finally { await h.close(); }
});

test("daily image chart reads retained logs across Beijing midnight and keeps recorded totals after rotation", async () => {
  const root = await mkdtemp(join(tmpdir(), "gptfree-daily-"));
  const eventsFile = join(root, "pool-events.jsonl");
  const statsFile = join(root, "pool-stats.json");
  const nowMs = Date.parse("2026-11-28T16:30:00.000Z");
  const line = (t, ok, event = "image_call") => JSON.stringify({ t, event, ok, slot: "s0123456789", secret: "fixture-secret" });
  const earlierSuccess = line("2026-11-27T15:59:59.000Z", true);
  await writeFile(eventsFile + ".1", [earlierSuccess, earlierSuccess, "{ malformed event"].join("\n") + "\n");
  await writeFile(eventsFile, [line("2026-11-27T16:00:00.000Z", false),
    line("2026-11-28T16:10:00.000Z", false, "quota_sweep"), line("2026-11-28T17:00:00.000Z", true)].join("\n") + "\n");
  const h = await harness({ poolRead: async () => [], startSweep: null, eventsFile, statsFile, clock: () => nowMs });
  try {
    assert.equal((await h.api("stats/daily", undefined, { bearer: "" })).status, 403);
    assert.equal((await h.api("stats/daily?days=7", undefined, { origin: "https://example.invalid" })).status, 403);
    assert.equal((await h.api("stats/daily?days=31")).status, 400);
    const { status, json } = await h.api("stats/daily");
    assert.equal(status, 200);
    assert.equal(json.timeZone, "Asia/Shanghai");
    assert.equal(json.days.length, 14);
    assert.equal(json.totals.success, 2);
    assert.equal(json.totals.failed, 1);
    assert.deepEqual(json.days.slice(-4), [
      { date: "2026-11-26", success: null, failed: null },
      { date: "2026-11-27", success: 2, failed: 0 },
      { date: "2026-11-28", success: 0, failed: 1 },
      { date: "2026-11-29", success: 0, failed: 0 },
    ]);
    assert.equal(json.coverageFrom, "2026-11-27T15:59:59.000Z");
    assert.doesNotMatch(JSON.stringify(json), /fixture-secret|s0123456789/);

    const eventTime = Date.parse("2026-11-28T16:29:59.000Z");
    await Promise.all([
      recordImageCall({ success: true, count: 2, eventTime }, { statsFile, eventsFile }),
      recordImageCall({ success: false, eventTime }, { statsFile, eventsFile }),
    ]);
    await writeFile(eventsFile, "");
    await rm(eventsFile + ".1");
    const recent = (await h.api("stats/daily?days=7")).json;
    assert.equal(recent.days.length, 7);
    assert.deepEqual(recent.days.at(-1), { date: "2026-11-29", success: 2, failed: 1 });
    assert.deepEqual(recent.totals, { success: 4, failed: 2 });
    assert.equal((await h.api("stats/daily?days=30")).json.days.length, 30);
  } finally { await h.close(); await rm(root, { recursive: true, force: true }); }
});

test("GUI is restricted to loopback, never LAN-exposed", async () => {
  const bad = createGuiService({ port: 0, bind: "0.0.0.0" });
  await assert.rejects(bad.listen(), /127.0.0.1/);
});

test("GUI auto-connects Magpie after successful pool import, no separate login", async () => {
  let linked = 0;
  const h = await harness({
    onPoolChange: async () => { linked++; return { connected: true }; },
    batch: async () => ({ total: 1, added: 1, reused: 0, failed: [] }),
  });
  try {
    await h.api("preview", { text: `owner@example.com----pass----${seed}` });
    assert.equal((await h.api("start", { mode: "pool", consent: true })).status, 202);
    let state;
    for (let i = 0; i < 40; i++) {
      state = (await h.api("status")).json;
      if (state.state === "completed") break;
      await new Promise((resolve) => setTimeout(resolve, 15));
    }
    assert.equal(state.result.added, 1);
    assert.equal(state.providerConnected, true);
    assert.equal(linked, 1);
  } finally { await h.close(); }
});

test("only DSH HTTP pool import is exposed by GUI and failed batch cannot connect", async () => {
  const h = await harness({
    onPoolChange: async () => { throw Error("should not connect"); },
    batch: async () => ({ total: 1, added: 0, reused: 0, failed: [{}] }),
  });
  try {
    await h.api("preview", { text: `owner@example.com----pass----${seed}` });
    assert.equal((await h.api("start", { mode: "native", consent: true })).status, 400);
    const started = await h.api("start", { mode: "pool", consent: true });
    assert.equal(started.status, 202);
    let state;
    for (let i = 0; i < 40; i++) {
      state = (await h.api("status")).json;
      if (state.state === "completed") break;
      await new Promise((resolve) => setTimeout(resolve, 15));
    }
    assert.equal(state.providerConnected, null);
    assert.equal(state.result.added, 0);
  } finally { await h.close(); }
});

test("GUI GET /api/draft enforces auth/origin, omits secrets from /ui HTML, and consumes one-shot", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-gui-draft-"));
  const file = join(dir, "accounts.txt");
  const secretTxt = `bad-line\nowner@example.com----topsecretpass----${seed}`;
  await writeFile(file, secretTxt, { mode: 0o600 });
  const h = await harness();
  try {
    const info = await h.service.stageDraft(file);
    assert.equal(info.filename, "accounts.txt");
    assert.equal(info.count, 1);
    assert.equal(info.errors, 1);

    // /ui HTML must not embed draft text or secrets
    const pageHtml = await (await fetch(h.base + "ui")).text();
    assert(!pageHtml.includes("topsecretpass"));
    assert(!pageHtml.includes("owner@example.com"));
    assert(!pageHtml.includes(seed));

    // Security checks on /api/draft
    assert.equal((await h.api("draft", undefined, { bearer: "0".repeat(64) })).status, 403);
    assert.equal((await h.api("draft", undefined, { origin: "https://attacker.test" })).status, 403);

    // First valid GET consumes draft; second returns hasDraft: false
    const first = await h.api("draft");
    assert.equal(first.status, 200);
    assert.equal(first.json.hasDraft, true);
    assert.equal(first.json.filename, "accounts.txt");
    assert.equal(first.json.text, secretTxt);
    assert.equal(first.json.validCount, 1);
    assert.equal(first.json.errorCount, 1);

    const second = await h.api("draft");
    assert.equal(second.status, 200);
    assert.equal(second.json.hasDraft, false);
  } finally {
    await h.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("GUI POST /api/sync and multi-account start progressively synchronize Providers", async () => {
  let syncCalls = 0;
  const h = await harness({
    onPoolChange: async () => {
      syncCalls++;
      return { connected: true, count: 2 };
    },
    batch: async (args) => {
      args.onProgress({ state: "added", line: 1, email: "a1***@example.com" });
      args.onProgress({ state: "added", line: 2, email: "a2***@example.com" });
      return { total: 2, added: 2, reused: 0, failed: [] };
    },
  });
  try {
    assert.equal((await h.api("sync", {}, { origin: "https://attacker.test" })).status, 403);
    const manualSync = await h.api("sync", {});
    assert.equal(manualSync.status, 200);
    assert.deepEqual(manualSync.json, { synced: true, connected: true, count: 2 });
    assert.equal(syncCalls, 1);

    syncCalls = 0;
    const twoAccounts = `a1@example.com----pw1----${seed}\na2@example.com----pw2----${seed}`;
    await h.api("preview", { text: twoAccounts });
    assert.equal((await h.api("start", { mode: "pool", consent: true })).status, 202);
    let state;
    for (let i = 0; i < 40; i++) {
      state = (await h.api("status")).json;
      if (state.state === "completed") break;
      await new Promise((resolve) => setTimeout(resolve, 15));
    }
    assert.equal(state.state, "completed");
    assert.equal(state.providerConnected, true);
    assert.equal(state.providerCount, 2);
    assert.equal(syncCalls >= 2, true);
  } finally { await h.close(); }
});

test("GUI exposes 额度统计 tab, per-account image quota pills, GET /api/stats, quotaOnly refresh, and stats cleanup on remove", async () => {
  const alice = "alice@example.com";
  const bob = "bob@example.com";
  const records = [
    { email: alice, accessToken: future(), totp: seed, password: "p1" },
    { email: bob, accessToken: future(), totp: seed, password: "p2" },
  ];
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email: alice, quota: 7, hasImageLimit: true, planType: "free" }, { statsStore: store });
  await recordImageCall({ email: alice, success: true, count: 1 }, { statsStore: store });
  await recordQuotaCheck({ email: bob, quota: 0, hasImageLimit: true, planType: "free", restoreAt: new Date(Date.now() + 600_000).toISOString() }, { statsStore: store });
  await recordImageCall({ email: bob, success: false, rateLimited: true, retryAfter: 600 }, { statsStore: store });

  let refreshCount = 0;
  const h = await harness({
    poolRead: async () => records,
    poolRemove: async (email) => {
      const idx = records.findIndex((r) => r.email === email);
      if (idx >= 0) records.splice(idx, 1);
    },
    statsStore: store,
    runWorker: async (payload) => {
      assert.equal(payload.action, "check_image_quota");
      refreshCount++;
      return {
        ok: true,
        quota: refreshCount === 1 ? 12 : 4,
        restore_at: null,
        has_image_limit: true,
        plan_type: refreshCount === 1 ? "plus" : "free",
      };
    },
  });
  try {
    // 1. UI HTML, CSS and JS contain per-account quota + 额度统计 tab, filter cards, quota sorting, and zero forbidden APIs
    for (const label of [
      'data-tab="stats"',
      "额度统计",
      "当前账号",
      "可用账号",
      "限流账号",
      'data-stats-filter="all"',
      'data-stats-filter="available"',
      'data-stats-filter="limited"',
      "statsQuotaSortBtn",
      "statsQuotaSortTh",
      "剩余额度",
      "成功调用",
      "失败调用",
      "refreshLimitedQuota",
      "refreshStatsQuota",
      "statsRows",
    ]) {
      assert(h.html.includes(label), "missing HTML element: " + label);
    }
    const styleCss = await (await fetch(h.base + "assets/style.css")).text();
    assert(styleCss.includes(".quota-pill"));
    assert(styleCss.includes(".stats-grid"));
    assert(styleCss.includes(".stat-card-active"));
    assert(styleCss.includes(".stat-card-filter.is-selected"));
    assert(styleCss.includes(".th-sort-btn"));
    const appJs = await (await fetch(h.base + "assets/app.js")).text();
    assert(appJs.includes('api("stats")'));
    assert(appJs.includes("quotaOnly: true"));
    assert(appJs.includes("生图额度："));
    assert(appJs.includes('statsFilter = "available"'));
    assert(appJs.includes('statsQuotaSort = "desc"'));
    assert(appJs.includes("limitedOnly: true"));
    assert(appJs.includes("filterAndSortStatsAccounts"));
    assert(!appJs.includes("innerHTML"));
    assert(!appJs.includes("localStorage"));

    // 2. Auth enforcement on /api/stats
    assert.equal((await h.api("stats", undefined, { bearer: "0".repeat(64) })).status, 403);
    assert.equal((await h.api("stats", undefined, { origin: "https://attacker.test" })).status, 403);

    // 3. Initial /api/stats & /api/accounts payload
    const st1 = await h.api("stats");
    assert.equal(st1.status, 200);
    assert.equal(st1.json.summary.total, 2);
    assert.equal(st1.json.summary.active, 1);
    assert.equal(st1.json.summary.limited, 1);
    assert.equal(st1.json.summary.totalQuota, 6);
    assert.equal(st1.json.summary.totalSuccess, 1);
    assert.equal(st1.json.summary.totalFail, 1);
    assert.equal(st1.json.accounts[0].imageQuota, 6);
    assert.equal(st1.json.accounts[0].quotaStatus, "available");
    assert.equal(st1.json.accounts[0].observedRemaining, 7);
    assert.equal(st1.json.accounts[0].estimatedRemaining, 6);
    assert.equal(st1.json.accounts[0].canGenerate, true);
    assert.equal(st1.json.accounts[1].imageQuota, 0);
    assert.equal(st1.json.accounts[1].quotaStatus, "limited");
    assert(!JSON.stringify(st1.json).includes(alice));
    assert(!JSON.stringify(st1.json).includes(records[0].accessToken));

    // 4. quotaOnly refresh updates both accounts via default refreshPoolAccount + injected runWorker
    const refreshed = await h.api("accounts/refresh", { all: true, quotaOnly: true });
    assert.equal(refreshed.status, 200);
    assert.equal(refreshed.json.quotaChecked, 2);
    assert.equal(refreshed.json.quotaStats.active, 2);
    assert.equal(refreshed.json.quotaStats.limited, 0);
    assert.equal(refreshed.json.quotaStats.totalQuota, 16);
    assert.equal(refreshed.json.accounts[0].planType, "plus");

    // 5. Removing alice cleans up per-account quota while preserving bob & totals
    const aliceId = st1.json.accounts[0].id;
    assert.equal((await h.api("remove", { id: aliceId })).status, 200);
    const st2 = await h.api("stats");
    assert.equal(st2.json.summary.total, 1);
    assert.equal(st2.json.summary.active, 1);
    assert.equal(st2.json.summary.totalQuota, 4);
    assert.equal(st2.json.summary.totalSuccess, 1);
    assert.equal(st2.json.summary.totalFail, 1);
  } finally {
    await h.close();
  }
});

test("GUI keeps a page usable across a plugin-host restart (persisted capability)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gptfree-session-"));
  const sessionFile = join(dir, "gui-sessions.json");
  const first = createGuiService({ port: 0, sessionFile, poolRead: async () => [] });
  const addr = await first.listen();
  const base = "http://127.0.0.1:" + addr.port + "/";
  let token;
  try {
    const html = await (await fetch(base + "ui")).text();
    token = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
    assert(token, "the page gets its capability");
    // The capability is written for the next host process.
    await new Promise((r) => setTimeout(r, 60));
    const stored = JSON.parse(await readFile(sessionFile, "utf8"));
    assert.equal(stored.sessions.length, 1);
    assert.equal(stored.sessions[0].id, token);
    assert(!JSON.stringify(stored).includes("@"), "no account data in the session file");
  } finally {
    await first.close();
  }

  // A restarted host (new process, new service) still accepts the open page.
  const second = createGuiService({ port: 0, sessionFile, poolRead: async () => [] });
  const addr2 = await second.listen();
  const base2 = "http://127.0.0.1:" + addr2.port + "/";
  try {
    const resumed = await fetch(base2 + "api/accounts", {
      headers: { Origin: "null", "X-GPTFree-Session": token },
    });
    assert.equal(resumed.status, 200, "an open page survives a host restart");
    // A capability never issued by this plugin is still refused.
    const forged = await fetch(base2 + "api/accounts", {
      headers: { Origin: "null", "X-GPTFree-Session": "0".repeat(64) },
    });
    assert.equal(forged.status, 403);
  } finally {
    await second.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("GUI POST /api/accounts/refresh with limitedOnly refreshes only rate-limited accounts", async () => {
  const alice = "alice@example.com";
  const bob = "bob@example.com";
  const records = [
    { email: alice, accessToken: future(), totp: seed, password: "p1" },
    { email: bob, accessToken: future(), totp: seed, password: "p2" },
  ];
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email: alice, quota: 9, hasImageLimit: true, planType: "free" }, { statsStore: store });
  await recordQuotaCheck({ email: bob, quota: 0, hasImageLimit: true, planType: "free", restoreAt: new Date(Date.now() - 10_000).toISOString() }, { statsStore: store });

  let workerCalls = 0;
  const h = await harness({
    poolRead: async () => records,
    statsStore: store,
    runWorker: async () => {
      workerCalls++;
      return { ok: true, quota: 14, restore_at: null, has_image_limit: true, plan_type: "free" };
    },
  });
  try {
    const res1 = await h.api("accounts/refresh", { limitedOnly: true, quotaOnly: true });
    assert.equal(res1.status, 200);
    assert.equal(workerCalls, 1);
    assert.equal(res1.json.total, 1);
    assert.equal(res1.json.quotaChecked, 1);
    assert.equal(res1.json.quotaStats.active, 2);
    assert.equal(res1.json.quotaStats.limited, 0);
    assert.equal(res1.json.quotaStats.totalQuota, 23);

    // Second run with zero limited accounts is a fast no-op
    const res2 = await h.api("accounts/refresh", { limitedOnly: true, quotaOnly: true });
    assert.equal(res2.status, 200);
    assert.equal(workerCalls, 1);
    assert.equal(res2.json.total, 0);
  } finally {
    await h.close();
  }
});

test("GUI POST /api/accounts/cleanup-invalid removes only account_deactivated and preserves healthy/transient accounts", async () => {
  const healthy = "healthy@example.com";
  const banned = "banned@example.com";
  const flaky = "flaky@example.com";
  const recoverable = "recover@example.com";
  const records = [
    { email: healthy, accessToken: future(), totp: seed, password: "p1" },
    { email: banned, accessToken: future(), totp: seed, password: "p2" },
    { email: flaky, accessToken: future(), totp: seed, password: "p3" },
    { email: recoverable, accessToken: future(), totp: seed, password: "p4" },
  ];
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email: healthy, quota: 12, hasImageLimit: true, planType: "free" }, { statsStore: store });
  await recordQuotaCheck({ email: banned, error: "unauthorized", httpStatus: 401 }, { statsStore: store });
  await recordQuotaCheck({ email: flaky, error: "unauthorized", httpStatus: 401 }, { statsStore: store });
  await recordQuotaCheck({ email: recoverable, error: "unauthorized", httpStatus: 401 }, { statsStore: store });

  const removedEmails = [];
  const checkedEmails = [];
  let syncCalls = 0;
  const h = await harness({
    poolRead: async () => records.slice(),
    poolRemove: async (email) => {
      removedEmails.push(email);
      const idx = records.findIndex((r) => r.email === email);
      if (idx >= 0) records.splice(idx, 1);
    },
    onPoolChange: async () => { syncCalls++; return { connected: true }; },
    statsStore: store,
    refreshAccount: async (row) => {
      checkedEmails.push(row.email);
      if (row.email === banned) {
        return { ok: false, status: "failed", renewed: false, deactivated: true, reason: "账号已被 OpenAI 封禁/停用（account_deactivated）" };
      }
      if (row.email === flaky) {
        return { ok: false, status: "failed", renewed: false, deactivated: false, reason: "网络超时" };
      }
      return { ok: true, status: "renewed", renewed: true };
    },
  });
  try {
    assert.ok(h.html.includes('id="cleanupInvalidPool"'));
    assert.ok(h.html.includes('id="cleanupInvalidStats"'));

    const res = await h.api("accounts/cleanup-invalid", {});
    assert.equal(res.status, 200);
    assert.equal(res.json.scope, "problematic");
    assert.equal(res.json.checked, 3);
    assert.equal(res.json.removed, 1);
    assert.equal(res.json.recovered, 1);
    assert.equal(res.json.kept, 1);
    assert.deepEqual(removedEmails, [banned]);
    assert.ok(!checkedEmails.includes(healthy));
    assert.equal(syncCalls, 1);
    assert.equal(records.length, 3);
    assert.ok(!res.json.removedAccounts[0].email.includes("banned@example.com"));
  } finally {
    await h.close();
  }
});

test("GUI async maintenance jobs run refresh/cleanup in background with live status and cancellation", async () => {
  const records = [1, 2, 3, 4].map((n) => ({
    email: `u${n}@example.com`, accessToken: future(), totp: seed, password: `p${n}`,
  }));
  const store = createInMemoryStatsStore();
  let inFlight = 0;
  let maxInFlight = 0;
  const h = await harness({
    poolRead: async () => records.slice(),
    statsStore: store,
    refreshAccount: async () => {
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 35));
      inFlight--;
      return { ok: true, status: "valid", renewed: false, quotaOk: true, imageQuota: 10 };
    },
  });
  try {
    assert.ok(h.html.includes('id="maintProgressBox"'));
    assert.ok(h.html.includes('id="sweepAutoRenew"'));
    assert.ok(h.html.includes('id="proxyPool"'));
    assert.ok(h.html.includes('id="errorBreakdownBox"'));
    assert.ok(h.html.includes('id="exportPoolBtn"'));
    assert.ok(h.html.includes('id="statsProblematicBtn"'));
    assert.ok(h.html.includes('id="alertsWebhookUrl"'));
    assert.ok(h.html.includes('id="testAlertBtn"'));

    const startRes = await h.api("accounts/refresh/start", { all: true, quotaOnly: true });
    assert.equal(startRes.status, 202);
    assert.equal(startRes.json.state, "running");
    assert.equal(startRes.json.total, 4);

    let finalJob = null;
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 25));
      const st = await h.api("maintenance/status");
      if (st.json.state === "completed") { finalJob = st.json; break; }
    }
    assert.ok(finalJob, "maintenance job should complete");
    assert.equal(finalJob.done, 4);
    assert.equal(finalJob.valid, 4);
    assert.ok(maxInFlight >= 2, `expected concurrent execution, got maxInFlight=${maxInFlight}`);

    // Proxy validation in POST /api/settings rejects invalid schemes with 400
    const badSettings = await h.api("settings", { proxy: { defaultProxy: "ftp://127.0.0.1:21" } });
    assert.equal(badSettings.status, 400);

    // Authenticated HTTP and SOCKS5 proxies are encrypted and masked in responses
    const authProxySettings = await h.api("settings", {
      proxy: {
        defaultProxy: "http://alice:supersecret@10.0.0.1:8080",
        proxyPool: ["socks5h://bob:topsecret@10.0.0.2:1080"],
        stickyBySlot: true,
      },
    });
    assert.equal(authProxySettings.status, 200);
    assert.equal(authProxySettings.json.settings.proxy.defaultProxy, "http://alice:***@10.0.0.1:8080");
    assert.deepEqual(authProxySettings.json.settings.proxy.proxyPool, ["socks5h://bob:***@10.0.0.2:1080"]);
    assert.equal(authProxySettings.json.settings.proxy.encrypted, true);
    assert.ok(!JSON.stringify(authProxySettings.json).includes("supersecret"));
    assert.ok(!JSON.stringify(authProxySettings.json).includes("topsecret"));

    // Plain unauthenticated proxies work cleanly too
    const goodSettings = await h.api("settings", {
      sweep: { autoRenewEnabled: true, renewBeforeHours: 12, maxRenewPerSweep: 4 },
      proxy: { defaultProxy: "http://127.0.0.1:7890", proxyPool: ["http://10.0.0.1:8080"], stickyBySlot: true },
    });
    assert.equal(goodSettings.status, 200);
    assert.equal(goodSettings.json.settings.sweep.renewBeforeHours, 12);
    assert.deepEqual(goodSettings.json.settings.proxy.proxyPool, ["http://10.0.0.1:8080"]);

    // GET /api/stats includes errorBreakdown
    const statsRes = await h.api("stats");
    assert.equal(statsRes.status, 200);
    assert.ok(statsRes.json.errorBreakdown && Array.isArray(statsRes.json.errorBreakdown.byCode));
  } finally {
    await h.close();
  }
});

test("GUI supports masked CSV/TXT account export and Webhook test alerts", async () => {
  const token = [
    Buffer.from('{"alg":"RS256"}').toString("base64url"),
    Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 12 * 3600 })).toString("base64url"),
    "sig",
  ].join(".");
  const records = [
    { email: "expiring-secret@example.com", password: "pw", totp: "JBSWY3DPEHPK3PXP", accessToken: token },
  ];
  const alertCalls = [];
  const h = await harness({
    poolRead: async () => records.slice(),
    alertSender: async (opts) => {
      alertCalls.push(opts);
      return { sent: true, skipped: false, status: 200 };
    },
  });
  try {
    // Test CSV export (masked, no raw email or password)
    const csvRes = await fetch(h.base + "api/accounts/export?scope=problematic&format=csv", {
      headers: { "X-GPTFree-Session": h.token, Origin: "null" },
    });
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.headers.get("x-export-count"), "1");
    const csvBody = await csvRes.text();
    assert.ok(csvBody.includes("slotTag,email,planType,state"));
    assert.ok(!csvBody.includes("expiring-secret@example.com"), "raw email must be masked");
    assert.ok(!csvBody.includes("JBSWY3DPEHPK3PXP"), "totp secret must never be exported");

    // Test TXT export
    const txtRes = await fetch(h.base + "api/accounts/export?scope=all&format=txt", {
      headers: { "X-GPTFree-Session": h.token, Origin: "null" },
    });
    assert.equal(txtRes.status, 200);
    const txtBody = await txtRes.text();
    assert.ok(txtBody.includes("GPT号池脱敏账号清单"));

    // Test Webhook alert validation and send
    const badAlert = await h.api("alerts/test", { webhookUrl: "http://user:pw@hooks.example.com/1" });
    assert.equal(badAlert.status, 400);
    const okAlert = await h.api("alerts/test", { webhookUrl: "https://open.feishu.cn/open-apis/bot/v2/hook/test-123" });
    assert.equal(okAlert.status, 200);
    assert.equal(okAlert.json.ok, true);
    assert.equal(alertCalls.length, 1);
    assert.equal(alertCalls[0].testMode, true);

    // Test POST /api/stats/reset button & endpoint
    assert.ok(h.html.includes('id="resetStatsBtn"'));
    const resetRes = await h.api("stats/reset", { all: true });
    assert.equal(resetRes.status, 200);
    assert.equal(resetRes.json.ok, true);
  } finally {
    await h.close();
  }
});

test("GUI supports proxy connectivity test, batch account actions, encrypted backup/restore, and search controls", async () => {
  const tokA = future();
  const tokB = future();
  const records = [
    { email: "batch-a@example.com", password: "pwA", totp: seed, accessToken: tokA },
    { email: "batch-b@example.com", password: "pwB", totp: seed, accessToken: tokB },
  ];
  let testedProxies = null;
  let syncCalls = 0;
  const h = await harness({
    poolRead: async () => records.slice(),
    poolWrite: async (acc) => {
      const idx = records.findIndex((r) => r.email === acc.email);
      if (idx >= 0) records[idx] = acc;
      else records.push(acc);
    },
    poolRemove: async (email) => {
      const idx = records.findIndex((r) => r.email === email);
      if (idx >= 0) records.splice(idx, 1);
    },
    onPoolChange: async () => {
      syncCalls++;
      return { connected: records.length > 0, count: records.length };
    },
    refreshAccount: async () => ({ ok: true, status: "valid", renewed: false }),
    probeQuota: async () => ({ ok: true, imageQuota: 10, rateLimited: false }),
    proxyTester: async (list) => {
      testedProxies = list;
      return list.map((p) => ({
        proxy: p.replace(/:[^:@/]+@/, ":***@"),
        ok: true,
        status: 200,
        latencyMs: 42,
        coolingDown: false,
        error: "",
      }));
    },
  });
  try {
    // 1. Verify new UI elements exist in dashboard HTML
    for (const id of [
      "poolSearchInput", "statsSearchInput", "logSearchInput",
      "poolBatchBar", "testProxyBtn", "backupPassphrase", "exportBackupBtn", "restoreBackupBtn",
    ]) {
      assert.ok(h.html.includes(`id="${id}"`), `HTML missing #${id}`);
    }

    // 2. Proxy test endpoint rehydrates masked encrypted proxy without leaking password
    await h.api("settings", {
      proxy: {
        defaultProxy: "socks5h://u1:supersecretpw@10.0.0.1:1080",
        proxyPool: ["http://10.0.0.2:8080"],
        stickyBySlot: true,
      },
    });
    const proxyRes = await h.api("proxy/test", {
      defaultProxy: "socks5h://u1:***@10.0.0.1:1080",
      proxyPool: ["http://10.0.0.2:8080"],
      stickyBySlot: true,
    });
    assert.equal(proxyRes.status, 200);
    assert.deepEqual(testedProxies, ["socks5h://u1:supersecretpw@10.0.0.1:1080", "http://10.0.0.2:8080"]);
    assert.equal(proxyRes.json.results.length, 2);
    assert.ok(!JSON.stringify(proxyRes.json).includes("supersecretpw"));

    // 3. Encrypted backup export + restore
    const badExport = await h.api("backup/export", { passphrase: "123" });
    assert.equal(badExport.status, 400);
    const exported = await h.api("backup/export", { passphrase: "backup-pass-1234" });
    assert.equal(exported.status, 200);
    assert.equal(exported.json.accountCount, 2);
    assert.ok(!exported.json.backup.includes("supersecretpw"));
    assert.ok(!exported.json.backup.includes("pwA"));

    // 4. Batch priority_on, priority_off, refresh (202 async), and remove
    const list1 = (await h.api("accounts")).json.accounts;
    const ids = list1.map((a) => a.id);
    const pOn = await h.api("accounts/batch", { action: "priority_on", ids });
    assert.equal(pOn.status, 200);
    assert.equal(pOn.json.priorityCount, 2);

    const pOff = await h.api("accounts/batch", { action: "priority_off", ids: [ids[0]] });
    assert.equal(pOff.status, 200);
    assert.equal(pOff.json.priorityCount, 1);

    const bRef = await h.api("accounts/batch", { action: "refresh", ids: [ids[0]] });
    assert.equal(bRef.status, 202);
    let mState;
    for (let i = 0; i < 40; i++) {
      mState = (await h.api("maintenance/status")).json;
      if (mState.state === "completed") break;
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.equal(mState.state, "completed");
    assert.equal(mState.total, 1);

    const bRem = await h.api("accounts/batch", { action: "remove", ids });
    assert.equal(bRem.status, 200);
    assert.equal(bRem.json.affected, 2);
    assert.equal(records.length, 0);

    // 5. Restore from encrypted backup recovers both accounts and syncs provider
    const badRestore = await h.api("backup/restore", { passphrase: "wrong-pass-9999", backup: exported.json.backup });
    assert.equal(badRestore.status, 400);

    const restored = await h.api("backup/restore", { passphrase: "backup-pass-1234", backup: exported.json.backup });
    assert.equal(restored.status, 200);
    assert.equal(restored.json.restoredAccounts, 2);
    assert.equal(restored.json.restoredProxy, true);
    assert.equal(records.length, 2);
    assert.ok(syncCalls >= 2);
  } finally {
    await h.close();
  }
});



