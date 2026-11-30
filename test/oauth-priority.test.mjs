import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CODEX_CLIENT_ID,
  buildCodexAuthorizeUrl,
  createWebOAuthFlow,
  generatePkcePair,
  openExternalUrl,
  parseCallbackInput,
} from "../lib/web-oauth.mjs";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fsPromises from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { publicPoolEvent } from "../lib/pool-event.mjs";
import { refreshCodexToken } from "../lib/web-oauth.mjs";
import { createHash } from "node:crypto";
import { createServer } from "node:net";
import { listPool, removePool, upsertPool } from "../lib/pool-vault.mjs";
import { webOAuthMethod } from "../lib/provider-native-signin.mjs";
import { createGuiService } from "../lib/gui-service.mjs";
import { renewAccount, rotateAccountsForTest } from "../lib/codex-pool.mjs";
import { createInMemoryStatsStore } from "../lib/pool-stats.mjs";
import {
  createDefaultSettings,
  normalizeSettings,
  readSettings,
  togglePrioritySlot,
} from "../lib/pool-settings.mjs";
import { POOL_MARKER, POOL_PROVIDER, accountSlotTag } from "../lib/pool-connection.mjs";

function makeFakeJwt(payload) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

async function openGui(options = {}) {
  const service = createGuiService({ port: 0, startSweep: null, sessionFile: false, ...options });
  const address = await service.listen();
  const base = "http://127.0.0.1:" + address.port + "/";
  const html = await (await fetch(base + "ui")).text();
  const token = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
  assert.ok(token, "GUI page capability issued");
  const api = async (route, body) => {
    const headers = { Origin: "null", "X-GPTFree-Session": token };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(base + "api/" + route, {
      method: body === undefined ? "GET" : "POST",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, data: await response.json() };
  };
  return { service, api, close: () => service.close() };
}

test("web-oauth builds standard Codex PKCE URL and parses callback URLs safely", () => {
  const pkce = generatePkcePair();
  assert.ok(pkce.verifier.length >= 43);
  assert.ok(pkce.challenge.length >= 43);

  const url = buildCodexAuthorizeUrl({ state: "st_abc123", codeChallenge: pkce.challenge });
  const parsed = new URL(url);
  assert.equal(parsed.origin, "https://auth.openai.com");
  assert.equal(parsed.pathname, "/oauth/authorize");
  assert.equal(parsed.searchParams.get("client_id"), CODEX_CLIENT_ID);
  assert.equal(parsed.searchParams.get("redirect_uri"), "http://localhost:1455/auth/callback");
  assert.equal(parsed.searchParams.get("code_challenge_method"), "S256");
  assert.equal(parsed.searchParams.get("state"), "st_abc123");

  assert.deepEqual(
    parseCallbackInput("http://localhost:1455/auth/callback?code=ac_good&state=st_abc123", "st_abc123"),
    { ok: true, code: "ac_good" },
  );
  assert.equal(
    parseCallbackInput("http://localhost:1455/auth/callback?code=ac_good&state=wrong", "st_abc123").ok,
    false,
  );
  assert.equal(
    parseCallbackInput("http://localhost:1455/auth/callback?error=access_denied", "st_abc123").ok,
    false,
  );
  assert.deepEqual(parseCallbackInput("ac_bare_code_12345", "st_abc123"), { ok: true, code: "ac_bare_code_12345" });
});

test("createWebOAuthFlow completes via loopback callback without leaking secrets in status", async () => {
  const saved = [];
  const fakeAccess = makeFakeJwt({
    exp: Math.floor(Date.now() / 1000) + 3600,
    email: "alice@example.com",
    "https://api.openai.com/auth": { chatgpt_plan_type: "plus", chatgpt_account_id: "acct_123" },
  });
  const fakeId = makeFakeJwt({ email: "alice@example.com" });

  const flow = await createWebOAuthFlow({
    callbackPort: 0,
    save: async (rec) => { saved.push(rec); },
    fetcher: async (url, init) => {
      assert.equal(url, "https://auth.openai.com/oauth/token");
      const params = new URLSearchParams(init.body);
      assert.equal(params.get("grant_type"), "authorization_code");
      assert.equal(params.get("code"), "code_loopback_1");
      assert.equal(params.get("client_id"), CODEX_CLIENT_ID);
      assert.ok(params.get("code_verifier"));
      return new Response(JSON.stringify({
        access_token: fakeAccess,
        refresh_token: "rt_secret_value",
        id_token: fakeId,
      }), { status: 200, headers: { "content-type": "application/json" } });
    },
  });

  try {
    assert.equal(flow.callbackListening, true);
    const cbRes = await fetch(`${flow.redirectUri}?code=code_loopback_1&state=${flow.state}`);
    assert.equal(cbRes.status, 200);
    const done = await flow.wait();
    assert.equal(done.state, "done");
    assert.equal(done.slotTag, accountSlotTag("alice@example.com"));
    assert.equal(done.planType, "plus");
    assert.equal(saved.length, 1);
    assert.equal(saved[0].email, "alice@example.com");
    assert.equal(saved[0].refreshToken, undefined);
    assert.equal(saved[0].authType, "oauth");
    const serialized = JSON.stringify(done);
    assert.ok(!serialized.includes("alice@example.com"), "raw email must not appear in status");
    assert.ok(!serialized.includes("rt_secret_value"), "refresh token must not appear in status");
    assert.ok(!serialized.includes(fakeAccess), "access token must not appear in status");
  } finally {
    flow.cancel();
  }
});

test("webOAuthMethod returns provider OAuth URL and completes via pasted callback", async () => {
  const claimed = [];
  let synced = 0;
  const fakeAccess = makeFakeJwt({
    exp: Math.floor(Date.now() / 1000) + 3600,
    email: "bob@example.com",
    "https://api.openai.com/auth": { chatgpt_plan_type: "free", chatgpt_account_id: "acct_bob" },
  });
  const method = webOAuthMethod({
    startFlow: (opts) => createWebOAuthFlow({
      ...opts,
      callbackPort: 0,
      save: async () => {},
      fetcher: async () => new Response(JSON.stringify({
        access_token: fakeAccess,
        refresh_token: "rt_bob",
        id_token: makeFakeJwt({ email: "bob@example.com" }),
      }), { status: 200 }),
    }),
    probeQuota: async () => ({ ok: true, imageQuota: 15, planType: "free", rateLimited: false }),
    claimSlotKey: (slot, key) => claimed.push({ slot, key }),
    syncPool: async () => { synced++; },
    activeKey: () => `${POOL_PROVIDER}#entry2`,
  });

  const started = await method.authorize();
  assert.ok(started.url.startsWith("https://auth.openai.com/oauth/authorize?"));
  assert.equal(started.method, "auto");
  const state = new URL(started.url).searchParams.get("state");
  const result = await started.callback(`http://localhost:1455/auth/callback?code=code_paste_bob&state=${state}`);
  assert.equal(result.type, "success");
  assert.equal(result.key, POOL_MARKER);
  assert.equal(result.metadata.poolSlot, accountSlotTag("bob@example.com"));
  assert.ok(!result.metadata.email.includes("bob@example.com"));
  assert.deepEqual(claimed, [{ slot: accountSlotTag("bob@example.com"), key: `${POOL_PROVIDER}#entry2` }]);
  assert.equal(synced, 1);
});

test("openExternalUrl only allows official https://auth.openai.com URLs and swallows spawn errors", () => {
  let called = null;
  openExternalUrl("https://auth.openai.com/oauth/authorize?client_id=test", {
    platform: "win32",
    spawner: (cmd, args, opts) => { called = { cmd, args, opts }; return { unref() {} }; },
  });
  assert.equal(called.cmd, "rundll32.exe");
  assert.equal(called.opts.shell, false);
  const listeners = {};
  assert.doesNotThrow(() => openExternalUrl("https://auth.openai.com/oauth/authorize?client_id=test", {
    platform: "linux",
    spawner: () => ({ on(ev, fn) { listeners[ev] = fn; }, unref() {} }),
  }));
  assert.equal(typeof listeners.error, "function");
  assert.doesNotThrow(() => listeners.error(Object.assign(new Error("spawn xdg-open ENOENT"), { code: "ENOENT" })));
  assert.doesNotThrow(() => openExternalUrl("https://auth.openai.com/oauth/authorize?client_id=test", {
    platform: "linux",
    spawner: () => { throw new Error("ENOENT"); },
  }));
  assert.throws(() => openExternalUrl("https://evil.example.com/oauth"), /仅允许打开官方 OpenAI/);
  assert.throws(() => openExternalUrl("javascript:alert(1)"), /仅允许打开官方 OpenAI/);
});

test("unprovenanced grants cannot renew", async () => {
  let calls = 0;
  await assert.rejects(renewAccount({ email: "oauth@example.com", refreshToken: "fixture" }, {
    refreshOAuth: () => { calls++; }, authenticate: () => { calls++; },
  }), /重新授权/);
  assert.equal(calls, 0);
});

async function registeredFixture(t) {
  const root = await mkdtemp(join(tmpdir(), "oauth-restart-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const socket = createServer();
  socket.listen(0, "127.0.0.1");
  await once(socket, "listening");
  const redirect = `http://127.0.0.1:${socket.address().port}/fixture/callback`;
  await new Promise(resolve => socket.close(resolve));
  for (const [key, value] of Object.entries({ MAGPIE_GPTFREE_HOME: root,
    MAGPIE_GPTFREE_OAUTH_CLIENT_ID: "fixture-only", MAGPIE_GPTFREE_OAUTH_REDIRECT_URI: redirect })) {
    const previous = process.env[key];
    process.env[key] = value;
    t.after(() => { if (previous === undefined) delete process.env[key]; else process.env[key] = previous; });
  }
  const flow = await createWebOAuthFlow({ fetcher: async (_, init) => {
    const form = new URLSearchParams(init.body);
    assert.equal(form.get("client_id"), "fixture-only");
    assert.equal(form.get("redirect_uri"), redirect);
    assert.equal(createHash("sha256").update(form.get("code_verifier")).digest("base64url"), params.get("code_challenge"));
    return Response.json({ access_token: makeFakeJwt({ email: "fixture@example.com" }), refresh_token: "fixture-first" });
  } });
  const params = new URL(flow.url).searchParams;
  assert.equal(params.get("scope"), "openid profile email offline_access");
  assert.equal(params.has("originator"), false);
  t.after(() => flow.cancel());
  await assert.rejects(flow.submitCallback("bare-code"));
  await assert.rejects(flow.submitCallback(`http://example.invalid/?code=fixture123&state=${flow.state}`));
  assert.equal((await flow.submitCallback(`${redirect}?code=fixture123&state=${flow.state}`)).state, "done");
  return root;
}

test("default browser vault survives restart and consumes one grant across two Node processes", async (t) => {
  const root = await registeredFixture(t);
  const [first] = await listPool({ root });
  assert.equal(first.authType, "oauth");
  assert.equal(first.refreshToken, "fixture-first");
  assert.equal(first.idToken, undefined);
  const script = `
    import assert from 'node:assert/strict';
    import { appendFile } from 'node:fs/promises';
    import { once } from 'node:events';
    import { listPool } from './lib/pool-vault.mjs';
    import { renewAccount } from './lib/codex-pool.mjs';
    import { refreshCodexToken } from './lib/web-oauth.mjs';
    const [row] = await listPool();
    if (process.argv[1] === 'renew') {
      const start = once(process, 'message');
      process.send('ready');
      await start;
      const next = await renewAccount(row, { refreshOAuth: opts => refreshCodexToken({ ...opts, fetcher: async (_, init) => {
        assert.deepEqual(Object.fromEntries(new URLSearchParams(init.body)), { grant_type: 'refresh_token', client_id: 'fixture-only', refresh_token: 'fixture-first' });
        await appendFile(process.env.MAGPIE_GPTFREE_HOME + '/calls', '1');
        return Response.json({ access_token: 'fixture-access', refresh_token: 'fixture-next' });
      } }), verify: async () => ({ accepted: true }) });
      assert.equal(next.accessToken, 'fixture-access');
    } else {
      assert.equal(row.accessToken, 'fixture-access');
      assert.equal(row.refreshToken, 'fixture-next');
      assert.equal(row.generation, process.argv[2]);
      assert.ok(row.revision > 1);
    }
    process.disconnect();`;
  function worker(mode) {
    const child = spawn(process.execPath, ["--input-type=module", "-e", script, mode, first.generation], { stdio: ["ignore", "ignore", "inherit", "ipc"] });
    t.after(() => child.kill());
    return { child, ready: mode === "renew" && once(child, "message"), exit: once(child, "exit") };
  }
  const workers = [worker("renew"), worker("renew")];
  await Promise.all(workers.map(w => w.ready));
  for (const w of workers) w.child.send("start");
  for (const w of workers) assert.equal((await w.exit)[0], 0);
  assert.equal((await worker("read").exit)[0], 0);
  assert.equal(await readFile(join(root, "calls"), "utf8"), "1");
});

test("a deletion and password re-add invalidate an outstanding rotation", async t => {
  await registeredFixture(t);
  const [row] = await listPool();
  const password = { email: row.email, password: "fixture-password", totp: "", accessToken: "fixture-password-access" };
  const refreshOAuth = async () => {
    await removePool(row.email);
    await upsertPool(password);
    return { accessToken: "late-access", refreshToken: "late-refresh" };
  };
  await assert.rejects(renewAccount(row, { refreshOAuth }), /重新授权/);
  const [current] = await listPool();
  assert.notEqual(current.generation, row.generation);
  assert.equal(current.accessToken, password.accessToken);
  await assert.rejects(upsertPool({ ...password, password: "" }), /密码账号/);
  assert.equal((await listPool())[0].password, password.password);
});

test("rotation commit failure consumes the grant and prevents replay", async t => {
  const root = await registeredFixture(t);
  const [row] = await listPool();
  let attempted = false;
  const rename = fsPromises.rename;
  try {
    await assert.rejects(renewAccount(row, { refreshOAuth: async () => {
      fsPromises.rename = async (from, to) => {
        if (to === join(root, "pool.enc.json")) {
          attempted = true;
          throw new Error("fixture write failure");
        }
        return rename(from, to);
      };
      syncBuiltinESMExports();
      return { accessToken: "rotated-access", refreshToken: "rotated-refresh" };
    } }), /重新授权/);
  } finally { fsPromises.rename = rename; syncBuiltinESMExports(); }
  assert.equal(attempted, true);
  const [latest] = await listPool();
  assert.equal(latest.refreshToken, undefined);
  assert.equal(latest.accessToken, "");
  let calls = 0;
  await assert.rejects(renewAccount(row, { refreshOAuth: () => { calls++; } }), /重新授权/);
  assert.equal(calls, 0);
});

for (const failure of ["timeout", "invalid_grant"]) {
  test(`registered refresh classifies ${failure} and coalesces concurrent requests`, async t => {
    await registeredFixture(t);
    const [row] = await listPool();
    let calls = 0;
    const refreshOAuth = opts => refreshCodexToken({ ...opts, fetcher: async () => {
      calls++;
      if (failure === "timeout") throw new Error("fixture-sensitive-detail");
      return Response.json({ error: failure, error_description: "fixture-sensitive-detail" }, { status: 400 });
    } });
    const expected = failure === "timeout" ? /连接失败，可重试/ : /重新授权/;
    await Promise.all([1, 2].map(() => assert.rejects(renewAccount(row, { refreshOAuth }), expected)));
    assert.equal(calls, 1);
    const [latest] = await listPool();
    assert.equal(latest.accessToken, "");
    assert.equal(latest.refreshToken, undefined);
  });
}

test("registered client rejects borrowed IDs, non-loopback callbacks and configuration drift", async t => {
  await registeredFixture(t);
  const [row] = await listPool();
  process.env.MAGPIE_GPTFREE_OAUTH_CLIENT_ID = "another-fixture";
  let calls = 0;
  await assert.rejects(renewAccount(row, { refreshOAuth: () => { calls++; } }), /重新授权/);
  assert.equal(calls, 0);
  assert.equal((await listPool())[0].refreshToken, "fixture-first");
  process.env.MAGPIE_GPTFREE_OAUTH_CLIENT_ID = CODEX_CLIENT_ID;
  await assert.rejects(createWebOAuthFlow(), /配置无效/);
  process.env.MAGPIE_GPTFREE_OAUTH_CLIENT_ID = "fixture-only";
  process.env.MAGPIE_GPTFREE_OAUTH_REDIRECT_URI = "http://example.invalid/callback";
  await assert.rejects(createWebOAuthFlow(), /配置无效/);
});

test("public event projection drops credentials and arbitrary upstream text", () => {
  const entry = { event: "quota_sweep", ok: false, reason: "fixture-detail", refreshToken: "fixture-grant", code: "fixture-grant" };
  assert.deepEqual(publicPoolEvent(entry), { event: "quota_sweep", ok: false });
});

test("prioritySlots schedules priority pool accounts ahead of normal accounts across strategies", () => {
  const accounts = [
    { email: "norm1@example.com" },
    { email: "prio1@example.com" },
    { email: "norm2@example.com" },
    { email: "prio2@example.com" },
  ];
  const prio1Tag = accountSlotTag("prio1@example.com");
  const prio2Tag = accountSlotTag("prio2@example.com");
  const stats = {
    accounts: {
      [accountSlotTag("norm1@example.com")]: { imageQuota: 50, limitedUntil: null },
      [prio1Tag]: { imageQuota: 3, limitedUntil: null },
      [accountSlotTag("norm2@example.com")]: { imageQuota: 40, limitedUntil: null },
      [prio2Tag]: { imageQuota: 10, limitedUntil: null },
    },
  };

  // quotaFirst: priority pool (prio2=10, prio1=3) leads ahead of normal pool (norm1=50, norm2=40)
  const quotaOrdered = rotateAccountsForTest(accounts, stats, {
    strategy: "quotaFirst",
    skipRateLimited: true,
    prioritySlots: [prio1Tag, prio2Tag],
  });
  assert.deepEqual(
    quotaOrdered.map((a) => a.email),
    ["prio2@example.com", "prio1@example.com", "norm1@example.com", "norm2@example.com"],
  );

  // roundRobin: priority pool rotates among itself first, normal accounts follow
  const rr1 = rotateAccountsForTest(accounts, stats, {
    strategy: "roundRobin",
    skipRateLimited: true,
    prioritySlots: [prio1Tag, prio2Tag],
  });
  const rr2 = rotateAccountsForTest(accounts, stats, {
    strategy: "roundRobin",
    skipRateLimited: true,
    prioritySlots: [prio1Tag, prio2Tag],
  });
  assert.ok(["prio1@example.com", "prio2@example.com"].includes(rr1[0].email));
  assert.ok(["prio1@example.com", "prio2@example.com"].includes(rr1[1].email));
  assert.notEqual(rr1[0].email, rr2[0].email, "priority pool rotates internally under roundRobin");

  // Rate-limited priority account falls behind available normal accounts
  const future = new Date(Date.now() + 3600_000).toISOString();
  const limitedStats = {
    accounts: {
      ...stats.accounts,
      [prio1Tag]: { imageQuota: 0, limitedUntil: future },
    },
  };
  const withLimited = rotateAccountsForTest(accounts, limitedStats, {
    strategy: "preferred",
    skipRateLimited: true,
    prioritySlots: [prio1Tag, prio2Tag],
  });
  assert.equal(withLimited[0].email, "prio2@example.com");
  assert.equal(withLimited[withLimited.length - 1].email, "prio1@example.com");
});

test("GUI priority toggle and OAuth endpoints persist state cleanly without secrets", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gptfree-prio-oauth-"));
  const settingsFile = join(dir, "pool-settings.json");
  const pool = [
    { email: "first@example.com", password: "p", totp: "t", accessToken: makeFakeJwt({ exp: 9999999999 }) },
    { email: "second@example.com", password: "p", totp: "t", accessToken: makeFakeJwt({ exp: 9999999999 }) },
  ];
  let cacheInvalidated = 0;
  let openedUrl = "";
  const harness = await openGui({
    poolRead: async () => pool.slice(),
    poolWrite: async (rec) => { pool.push(rec); },
    poolRemove: async (email) => {
      const i = pool.findIndex((x) => x.email === email);
      if (i >= 0) pool.splice(i, 1);
    },
    statsStore: createInMemoryStatsStore(),
    settingsFile,
    eventsFile: false,
    invalidateRotationCache: () => { cacheInvalidated++; },
    openUrl: (u) => { openedUrl = u; },
    probeQuota: async (rec, opts) => {
      // Simulate real probeAccountImageQuota recording stats into statsStore
      const { recordQuotaCheck } = await import("../lib/pool-stats.mjs");
      await recordQuotaCheck({ email: rec.email, quota: 120, planType: "plus", rateLimited: false }, opts);
      return { ok: true, imageQuota: 120, planType: "plus", rateLimited: false };
    },
    oauthStart: (opts) => createWebOAuthFlow({
      ...opts,
      callbackPort: 0,
      fetcher: async () => new Response(JSON.stringify({
        access_token: makeFakeJwt({ exp: 9999999999, email: "webuser@example.com" }),
        refresh_token: "rt_webuser",
        id_token: makeFakeJwt({ email: "webuser@example.com" }),
      }), { status: 200 }),
    }),
  });

  try {
    // 1. Toggle priority on the second account
    const list1 = await harness.api("accounts");
    assert.equal(list1.status, 200);
    assert.equal(list1.data.priorityCount, 0);
    const secondId = list1.data.accounts[1].id;

    const prioOn = await harness.api("priority", { id: secondId, priority: true });
    assert.equal(prioOn.status, 200);
    assert.equal(prioOn.data.priority, true);
    assert.equal(prioOn.data.priorityCount, 1);
    assert.equal(cacheInvalidated, 1);

    const list2 = await harness.api("accounts");
    assert.equal(list2.data.priorityCount, 1);
    // Priority account automatically sorts to the front of the list
    assert.equal(list2.data.accounts[0].id, secondId);
    assert.equal(list2.data.accounts[0].priority, true);
    assert.equal(list2.data.accounts[1].priority, false);

    const savedRaw = await readFile(settingsFile, "utf8");
    assert.ok(!savedRaw.includes("@"), "settings must only store slot hashes");
    assert.ok(savedRaw.includes(accountSlotTag("second@example.com")));

    // 2. Removing the priority account prunes its slot tag from settings
    const rem = await harness.api("remove", { id: secondId });
    assert.equal(rem.status, 200);
    const afterRemove = await readSettings({ file: settingsFile });
    assert.deepEqual(afterRemove.rotation.prioritySlots, []);

    // 3. GUI Web OAuth flow: start -> open -> paste callback -> pool updated
    const started = await harness.api("oauth/start", {});
    assert.equal(started.status, 200);
    assert.equal(started.data.state, "waiting");
    assert.ok(started.data.url.startsWith("https://auth.openai.com/oauth/authorize?"));

    const opened = await harness.api("oauth/open", {});
    assert.equal(opened.status, 200);
    assert.equal(openedUrl, started.data.url);

    const state = new URL(started.data.url).searchParams.get("state");
    const cb = await harness.api("oauth/callback", {
      callbackUrl: `http://localhost:1455/auth/callback?code=gui_code_99&state=${state}`,
    });
    assert.equal(cb.status, 200);
    assert.equal(cb.data.state, "done");
    assert.equal(cb.data.slotTag, accountSlotTag("webuser@example.com"));
    assert.equal(cb.data.imageQuota, 120);
    assert.equal(cb.data.quotaChecked, true);
    assert.equal(cb.data.planType, "plus");

    const list3 = await harness.api("accounts");
    const webAcc = list3.data.accounts.find((a) => a.slotTag === accountSlotTag("webuser@example.com"));
    assert.ok(webAcc, "OAuth account appears in pool list");
    assert.equal(webAcc.authType, "oauth");
    assert.equal(webAcc.imageQuota, 120);
    assert.equal(webAcc.planType, "plus");
  } finally {
    await harness.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("togglePrioritySlot validates slot tags cleanly", () => {
  const s0 = createDefaultSettings();
  const tag = accountSlotTag("demo@example.com");
  const s1 = togglePrioritySlot(s0, tag, true);
  assert.deepEqual(s1.rotation.prioritySlots, [tag]);
  const s2 = togglePrioritySlot(s1, "not-a-slot", true);
  assert.deepEqual(s2.rotation.prioritySlots, [tag]);
  const s3 = togglePrioritySlot(s2, tag, false);
  assert.deepEqual(s3.rotation.prioritySlots, []);
  const norm = normalizeSettings({ rotation: { prioritySlots: [tag, tag, "bad@email.com"] } });
  assert.deepEqual(norm.rotation.prioritySlots, [tag]);
});
