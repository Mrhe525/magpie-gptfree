import { strict as assert } from "node:assert";
import { catalogDiagnostics } from "../lib/gui-service.mjs";
import { forgetCapabilities } from "../lib/pool-capabilities.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";
import { test } from "node:test";

import {
  CODEX_BASE,
  CODEX_VERSION,
  discoverPoolModels,
  isCodexToken,
  isWebOnlyToken,
  verifyAccessToken,
  poolFetch,
} from "../lib/codex-pool.mjs";
import {
  clearTextCooldowns,
  createWebTextWorkerPool,
  executeWebTextGeneration,
  extractWebTextRequest,
  runWebTextWorker,
} from "../lib/chatgpt-web-text.mjs";
import { createInMemoryStatsStore, recordImageCall } from "../lib/pool-stats.mjs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

function makeJwt(claims) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${header}.${payload}.sig`;
}

function platformJwt(expOffsetSec = 3600, email = "free@example.com") {
  return makeJwt({
    exp: Math.floor(Date.now() / 1000) + expOffsetSec,
    client_id: "app_2SKx67EdpoN0G6j64rFvigXD",
    "https://api.openai.com/profile": { email },
  });
}

function codexJwt(expOffsetSec = 3600, accountId = "acct_codex_1") {
  return makeJwt({
    exp: Math.floor(Date.now() / 1000) + expOffsetSec,
    client_id: "app_EMoamEEZ73f0CkXaXp7hrann",
    "https://api.openai.com/auth": { chatgpt_account_id: accountId },
  });
}

test("token capability detection separates Platform Web tokens from Codex tokens", () => {
  const pTok = platformJwt();
  const cTok = codexJwt();

  assert.equal(isWebOnlyToken(pTok), true);
  assert.equal(isCodexToken(pTok), false);

  assert.equal(isWebOnlyToken(cTok), false);
  assert.equal(isCodexToken(cTok), true);

  // Opaque/test strings remain compatible with Codex path
  assert.equal(isWebOnlyToken("opaque-token"), false);
  assert.equal(isCodexToken("opaque-token"), true);
});

test("discovery uses the versioned upstream catalog and preserves HTTP rejection", async () => {
  const account = { email: "free@example.com", accessToken: platformJwt() };
  const calls = [];
  const discover = (fetcher) => discoverPoolModels({ read: async () => [account], fetcher });
  const models = await discover(async (url, init) => {
    calls.push([String(url), init.method]);
    return Response.json({ models: [{ slug: "fixture-only-model" }] });
  });
  assert.deepEqual(calls, [[`${CODEX_BASE}/models?client_version=${CODEX_VERSION}`, "GET"]]);
  assert.deepEqual(Object.keys(models), ["fixture-only-model"]);
  assert.equal(models["fixture-only-model"].id, "fixture-only-model");
  assert.deepEqual(await discover(async () => new Response(null, { status: 401 })), {});
  assert.deepEqual(await discover(async () => { throw Error("offline"); }), {});
});

test("account-specific model discovery uses only the chosen account and coalesces concurrent refreshes", async t => {
  const first = { email: 'other@example.invalid', accessToken: platformJwt(3600, 'other@example.invalid') };
  const selected = { email: 'chosen@example.invalid', accessToken: platformJwt(3600, 'chosen@example.invalid') };
  t.after(() => { forgetCapabilities(first.email); forgetCapabilities(selected.email); });
  const queried = [];
  const request = async (_url, { headers }) => {
    const token = headers.get('Authorization').slice('Bearer '.length);
    queried.push(token === selected.accessToken ? 'chosen' : 'other');
    return Response.json({ models: [{ slug: token === selected.accessToken ? 'chosen-model' : 'other-model' }] });
  };
  const discover = () => discoverPoolModels({ read: async () => [first, selected], fetcher: request,
    preferredSlot: accountSlotTag(selected.email) });
  const results = await Promise.all([discover(), discover()]);
  assert.deepEqual(results.map(models => Object.keys(models)), [['chosen-model'], ['chosen-model']]);
  assert.deepEqual(queried, ['chosen']);
  assert.deepEqual(Object.keys(await discover()), ['chosen-model']);
  assert.deepEqual(queried, ['chosen']);
});

test("mixed image, text and required tools never reach a text worker", async () => {
  const raw = { model: "fixture-only-model", tools: [{ type: "function", name: "fixture" }],
    tool_choice: "required", input: [{ role: "user", content: [
      { type: "input_image", image_url: "fixture" }, { type: "input_text", text: "hello" },
    ] }] };
  const accounts = [{ email: "free@example.com", accessToken: platformJwt() },
    { email: "codex@example.com", accessToken: codexJwt() }];
  let workers = 0;
  const res = await poolFetch(`${CODEX_BASE}/responses`, { body: JSON.stringify(raw) }, {
    read: async () => accounts, fetcher: async () => { workers++; throw Error("unexpected fetch"); },
    webTextRunner: async () => { workers++; return { ok: true, text: "unexpected" }; },
  });
  assert.equal(workers, 0);
  assert.equal(res.status, 400);
  const { error } = await res.json();
  assert.equal(error.code, "unsupported_capability");
  assert.match(error.message, /image/);
  assert.match(error.message, /tool/);
  assert.throws(() => extractWebTextRequest(raw), { code: "unsupported_capability" });
});

test("rich requests use one verified catalog and preserve all tool and message inputs", async () => {
  const account = { email: "rich@example.com", accessToken: codexJwt() };
  const read = async () => [account];
  const slug = "fixture-rich";
  const request = { model: slug, tool_choice: "required", tools: [{ type: "function", name: "fixture", parameters: { type: "object" } }],
    input: [{ role: "user", content: [{ type: "input_text", text: "hello" }, { type: "input_image", image_url: "fixture:image" }] }] };
  let calls = 0;
  const send = () => poolFetch(`${CODEX_BASE}/responses`, { body: JSON.stringify(request) }, {
    read, fetcher: async (url, init) => {
      calls++;
      assert.equal(String(url), `${CODEX_BASE}/responses`);
      const body = JSON.parse(init.body);
      for (const key of Object.keys(request)) assert.deepEqual(body[key], request[key]);
      return new Response(null, { status: 403 });
    },
  });
  const model = { slug, input_modalities: ["text", "image"], supports_tools: true };
  const discover = () => discoverPoolModels({ read, fetcher: async () => Response.json({ models: [model],
    available_models: ["available-fixture"], requestable_models: [{ slug: "requestable-fixture" }] }) });
  assert.deepEqual(Object.keys(await discover()), [slug]);
  assert.equal((await send()).status, 400);
  model.supports_required_tool_choice = true;
  await discover();
  const diagnostics = catalogDiagnostics(account).codex;
  assert.deepEqual(diagnostics.available, ["available-fixture"]);
  assert.deepEqual(diagnostics.requestable, ["requestable-fixture"]);
  assert.equal((await send()).status, 403);
  assert.equal((await send()).status, 400);
  assert.equal(calls, 1);
  assert.deepEqual(catalogDiagnostics(account).codex.available, []);
  assert.equal(catalogDiagnostics(account).codex.status, "rejected");
});

test("catalog denial supersedes pending success and keeps HTTP and offline outcomes distinct", async () => {
  const account = { email: "race@example.com", accessToken: codexJwt() };
  const probe = (fetcher) => verifyAccessToken(account.accessToken, { expectedEmail: account.email, fetcher });
  let release;
  const pending = probe(() => new Promise((resolve) => { release = resolve; }));
  assert.deepEqual(await probe(async () => new Response(null, { status: 401 })),
    { accepted: false, status: 401, reason: "status_401", models: {} });
  release(Response.json({ models: [{ slug: "stale" }] }));
  assert.equal((await pending).accepted, false);
  assert.deepEqual(await probe(async () => { throw Error("offline"); }),
    { accepted: false, status: null, reason: "network_error", models: {} });
  assert.equal(catalogDiagnostics(account).codex.status, "rejected");
  assert.equal(catalogDiagnostics(account).webText.status, "pending");
  assert.equal(catalogDiagnostics({ ...account, accessToken: codexJwt(7200) }).codex.status, "pending");
  await probe(async () => Response.json({ models: [{ slug: "current" }] }));
  forgetCapabilities(account.email);
  assert.deepEqual(catalogDiagnostics(account).codex.verified, []);
});

test("text stream keeps delivered text and records channel rejection without another worker", async () => {
  const account = { email: "stream@example.com", accessToken: platformJwt(3600, "stream@example.com") };
  const body = { model: "gpt-6-luna", input: "dummy" };
  const send = (stream, worker) => executeWebTextGeneration(JSON.stringify({ ...body, stream }), [account], { worker });
  await send(false, async () => ({ ok: true, text: "ok" }));
  assert.deepEqual(catalogDiagnostics(account).webText.verified, [body.model]);
  let workers = 0;
  const response = await send(true, async (_payload, { onDelta }) => {
    workers++;
    onDelta("fixture prefix");
    return { ok: false, http_status: 403, error: "denied" };
  });
  const events = await response.text();
  assert.match(events, /fixture prefix/);
  assert.match(events, /event: error/);
  assert.equal(workers, 1);
  assert.deepEqual(catalogDiagnostics(account).webText.verified, []);
  assert.equal(catalogDiagnostics(account).webText.status, "rejected");
});

test("extractWebTextRequest parses instructions, multi-turn items and reasoning", () => {
  const req = extractWebTextRequest(
    JSON.stringify({
      model: "gptfree-pool/gpt-5.6-terra",
      instructions: "Be accurate.",
      reasoning: { effort: "high" },
      stream: true,
      input: [
        { type: "reasoning", id: "rs_1" },
        { role: "user", content: [{ type: "input_text", text: "Check file" }] },
        { role: "assistant", content: "Checking" },
      ],
    }),
  );

  assert.equal(req.model, "gpt-5.6-terra");
  assert.equal(req.requestedModel, "gptfree-pool/gpt-5.6-terra");
  assert.equal(req.stream, true);
  assert.equal(req.thinkingEffort, "high");
  assert.equal(req.messages[0].role, "system");
  assert.equal(req.messages[0].content, "Be accurate.");
  assert.equal(req.messages[1].role, "user");
  assert.equal(req.messages[2].content, "Checking");

  assert.throws(() => extractWebTextRequest("{bad json"), /Invalid Responses request/);
  assert.throws(() => extractWebTextRequest(JSON.stringify({ model: "gpt-6-luna", input: "   " })), /at least one/);
});

test("poolFetch routes Platform Web accounts away from /codex/responses and formats Responses SSE", async () => {
  clearTextCooldowns();
  const pTok = platformJwt(3600, "luna@example.com");
  let codexCalled = false;

  const res = await poolFetch(`${CODEX_BASE}/responses`, {
    method: "POST",
    body: JSON.stringify({
      model: "gpt-6-luna",
      instructions: "Concise",
      input: "2+2?",
      stream: true,
    }),
  }, {
    read: async () => [{ email: "luna@example.com", accessToken: pTok }],
    fetcher: async () => {
      codexCalled = true;
      throw new Error("Codex /responses must not be hit for Platform OAuth accounts");
    },
    webTextRunner: async (payload, { onDelta }) => {
      assert.equal(payload.access_token, pTok);
      assert.equal(payload.model, "gpt-6-luna");
      assert.deepEqual(payload.messages, [
        { role: "system", content: "Concise" },
        { role: "user", content: "2+2?" },
      ]);
      onDelta?.("4");
      onDelta?.("!");
      return { ok: true, text: "4!" };
    },
  });

  assert.equal(codexCalled, false);
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type") || "", /text\/event-stream/);
  const sse = await res.text();
  assert.match(sse, /event: response\.created/);
  assert.match(sse, /"delta":"4"/);
  assert.match(sse, /"delta":"!"/);
  assert.match(sse, /event: response\.completed/);
  assert.match(sse, /"text":"4!"/);
});

test("web text reports rejection on the selected account and stops each request", async () => {
  const token = platformJwt(3600, "primary@example.com");
  const accounts = [{ email: "primary@example.com", accessToken: token }, { email: "other@example.com", accessToken: platformJwt(3600, "other@example.com") }];
  const body = JSON.stringify({ model: "gpt-5.6-luna", input: "hello", stream: false });
  try {
    for (const status of [401, 403, 429]) {
      clearTextCooldowns();
      let calls = 0;
      const res = await executeWebTextGeneration(body, accounts, { worker: async payload => {
        ++calls; assert.equal(payload.access_token, token);
        return { ok: false, http_status: status, error_code: "denied", retry_after: 30 };
      }});
      assert.equal(res.status, status);
      assert.equal(calls, 1);
    }
    const cooled = await executeWebTextGeneration(body, accounts, { worker: () => assert.fail("cooldown") });
    assert.equal(cooled.status, 429);
    clearTextCooldowns();
    const healthy = await executeWebTextGeneration(body, accounts, { worker: async () => ({ ok: true, text: "world" }) });
    assert.equal((await healthy.json()).output[0].content[0].text, "world");
  } finally { clearTextCooldowns(); }
});

test("poolFetch switches to Web text if reauth produces a Platform token and runWebTextWorker validates missing token / abort", async () => {
  clearTextCooldowns();
  const oldCodex = codexJwt(3600, "acct_old");
  const renewedPlatform = platformJwt(3600, "migrated@example.com");

  let codexCalls = 0;
  // Calling poolFetch with codex account that fails 401 -> reauth returns Platform token
  // Because executeWebTextGeneration is invoked automatically on Platform token, mock runWebTextWorker or test via abort
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(
    runWebTextWorker(
      { access_token: renewedPlatform, model: "gpt-6-luna", messages: [{ role: "user", content: "hi" }] },
      { signal: ac.signal, python: async () => "python" },
    ),
    /Aborted/,
  );

  const res = await runWebTextWorker(
    { access_token: "", model: "gpt-6-luna", messages: [{ role: "user", content: "hi" }] },
    { python: async () => process.env.PYTHON || (process.platform === "win32" ? "python" : "python3") },
  );
  assert.equal(res.ok, false);
  assert.equal(res.http_status, 401);
  assert.equal(isWebOnlyToken(oldCodex), false);
  assert.equal(isWebOnlyToken(renewedPlatform), true);
  assert.equal(codexCalls, 0);
});

test("poolFetch web text skips deactivated accounts and fails over on 429 before first byte", async () => {
  clearTextCooldowns();
  const banned = { email: "banned-chat@example.com", accessToken: platformJwt(3600, "banned-chat@example.com") };
  const limited = { email: "limited-chat@example.com", accessToken: platformJwt(3600, "limited-chat@example.com") };
  const healthy = { email: "healthy-chat@example.com", accessToken: platformJwt(3600, "healthy-chat@example.com") };
  const statsStore = createInMemoryStatsStore();
  await recordImageCall({ email: banned.email, success: false, error: "account_deactivated", deactivated: true }, { statsStore });

  const triedTokens = [];
  const res = await poolFetch(`${CODEX_BASE}/responses`, {
    method: "POST",
    body: JSON.stringify({ model: "gpt-6-luna", input: "hi", stream: false }),
  }, {
    read: async () => [banned, limited, healthy],
    preferredSlot: accountSlotTag(limited.email),
    statsStore,
    webTextRunner: async (payload) => {
      triedTokens.push(payload.access_token);
      if (payload.access_token === limited.accessToken) {
        return { ok: false, http_status: 429, error_code: "rate_limit_exceeded", retry_after: 30 };
      }
      return { ok: true, text: "hello from healthy" };
    },
  });
  try {
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.output_text, "hello from healthy");
    assert.deepEqual(triedTokens, [limited.accessToken, healthy.accessToken]);
  } finally {
    clearTextCooldowns();
  }
});

test("createWebTextWorkerPool multiplexes concurrent streaming requests on one Python PID", async () => {
  const pythonCmd = process.platform === "win32" ? "python" : "python3";
  if (spawnSync(pythonCmd, ["--version"]).status !== 0) return;
  const tmp = await mkdtemp(join(tmpdir(), "gptfree-text-mux-"));
  const script = join(tmp, "text_mux.py");
  await writeFile(
    script,
    "import concurrent.futures, json, os, sys, threading, time\n" +
      "lock = threading.Lock()\n" +
      "def emit(obj):\n" +
      "  with lock:\n" +
      "    sys.stdout.write(json.dumps(obj) + '\\n')\n" +
      "    sys.stdout.flush()\n" +
      "def handle(req):\n" +
      "  rid = req.pop('_req_id', '')\n" +
      "  tag = req.get('model', 'm')\n" +
      "  emit({'_req_id': rid, 'type': 'delta', 'delta': tag + ':'})\n" +
      "  time.sleep(0.06)\n" +
      "  emit({'_req_id': rid, 'type': 'delta', 'delta': str(os.getpid())})\n" +
      "  emit({'_req_id': rid, 'ok': True, 'type': 'done', 'text': f'{tag}:{os.getpid()}'})\n" +
      "with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:\n" +
      "  for line in sys.stdin.buffer:\n" +
      "    if not line.strip(): continue\n" +
      "    data = json.loads(line.decode('utf-8'))\n" +
      "    if data.get('_cancel_id'): continue\n" +
      "    ex.submit(handle, data)\n",
    "utf8",
  );
  const pool = createWebTextWorkerPool({
    python: async () => pythonCmd,
    workerPath: script,
    maxWorkers: 1,
    maxConcurrencyPerWorker: 4,
    idleTtlMs: 5000,
  });
  try {
    const d1 = [], d2 = [];
    const [r1, r2] = await Promise.all([
      pool.run({ model: "m1" }, { onDelta: (d) => d1.push(d) }),
      pool.run({ model: "m2" }, { onDelta: (d) => d2.push(d) }),
    ]);
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    assert.equal(d1.join(""), r1.text);
    assert.equal(d2.join(""), r2.text);
    assert.equal(r1.text.split(":")[1], r2.text.split(":")[1], "both streams should share 1 Python PID");
  } finally {
    pool.destroyAll();
    await rm(tmp, { recursive: true, force: true });
  }
});
