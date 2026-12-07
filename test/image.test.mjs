import { strict as assert } from "node:assert";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CODEX_BASE, discoverPoolModels, getInFlightImageCount, poolFetch, probeAccountImageQuota, refreshPoolAccount,
  rotateAccountsForTest, setPoolEventsFile,
} from "../lib/codex-pool.mjs";
import {
  IMAGE_MODEL_ID,
  buildImageModelCatalog,
  checkWebImageQuota,
  createPythonWorkerPool,
  executeWebImageGeneration,
  isImageModelId,
  parseImageRequest,
  runWebImageWorker,
  supportsGifOutput,
} from "../lib/chatgpt-web-image.mjs";
import {
  createInMemoryStatsStore, isAccountCoolingDown, isAccountRateLimited, isAccountUnavailable,
  readDailyImageStats, readPoolStats, recordImageCall, recordQuotaCheck,
  deriveImageAvailability, recordWebAuthorization, sanitizeStatsMessage, summarizePoolStats,
} from "../lib/pool-stats.mjs";
import { accountSlotTag, buildSlotAuthBody } from "../lib/pool-connection.mjs";
import { GPTFreePoolPlugin } from "../index.mjs";

const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
function jwt(delta, email = "a@example.com") {
  return [
    Buffer.from('{"alg":"RS256","typ":"JWT"}').toString("base64url"),
    Buffer.from(JSON.stringify({
      exp: Math.floor(Date.now() / 1000) + delta, email,
      "https://api.openai.com/auth": { chatgpt_account_id: "acct123" },
    })).toString("base64url"),
    "signature",
  ].join(".");
}

test("quota history distinguishes observation, consumption, omission and failed query", async () => {
  const email = "fixture@example.com";
  const account = { email, accessToken: jwt(3600, email) };
  const target = { statsStore: createInMemoryStatsStore() };
  const snapshot = async () => summarizePoolStats([account], await readPoolStats(target)).accounts[0];
  await recordQuotaCheck({ email, quota: 3 }, target);
  await recordImageCall({ email, success: true }, target);
  const measured = await snapshot();
  assert.equal(measured.observedRemaining, 3);
  assert.equal(measured.estimatedRemaining, 2);
  await recordQuotaCheck({ email, error: "timeout", httpStatus: 504 }, target);
  const failed = await snapshot();
  assert.equal(failed.lastConfirmedAt, measured.lastConfirmedAt);
  assert.equal(failed.canGenerate, false);
  const unknown = { statsStore: createInMemoryStatsStore() };
  await recordImageCall({ email, success: true }, unknown);
  const probe = await probeAccountImageQuota(account, { ...unknown, runWorker: async () => ({ ok: true }) });
  assert.equal(probe.imageQuota, null);
  const row = summarizePoolStats([account], await readPoolStats(unknown)).accounts[0];
  assert.equal(row.canGenerate, true);
  assert.equal(row.estimatedRemaining, null);
});

test("early image gate allows unchecked accounts and blocks explicitly exhausted accounts", async () => {
  const email = "gate@example.com";
  const account = { email, accessToken: jwt(3600, email) };
  const statsStore = createInMemoryStatsStore();
  let calls = 0;
  const request = () => poolFetch(CODEX_BASE + "/images/generations", {
    body: JSON.stringify({ model: "gpt-image-2", prompt: "tree" }),
  }, {
    read: async () => [account],
    statsStore,
    runWorker: async () => {
      calls++;
      return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
    },
  });
  assert.equal((await request()).status, 200);
  assert.equal(calls, 1);
  await recordQuotaCheck({ email, quota: 0 }, { statsStore });
  const limited = await request();
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get("retry-after"), null);
  assert.equal((await limited.json()).error.code, "image_quota_exhausted");
  await recordQuotaCheck({ email, quota: 0, retryAfter: 90 }, { statsStore });
  assert.equal((await request()).headers.get("retry-after"), "90");
  await recordQuotaCheck({ email, error: "unauthorized", httpStatus: 401 }, { statsStore });
  assert.equal((await request()).status, 401);
  assert.equal(calls, 1);
});

test("quota reset boundary requires a completed observation and legacy zero needs evidence", async () => {
  const email = "boundary@example.com";
  const account = { email, accessToken: jwt(3600) };
  const statsStore = createInMemoryStatsStore();
  const tag = accountSlotTag(email);
  statsStore.state.version = 1;
  statsStore.state.accounts[tag] = { imageQuota: 0 };
  const reset = Date.now() + 60000;
  const view = async (at) => deriveImageAvailability(account, await readPoolStats({ statsStore }), at);
  assert.equal((await view(reset)).state, "unchecked");
  await recordQuotaCheck({ email, quota: 0, restoreAt: new Date(reset).toISOString() }, { statsStore });
  assert.equal((await view(reset - 1000)).state, "limited");
  assert.equal((await view(reset)).state, "recheck");
  assert.equal((await view(reset)).canGenerate, false);
  await recordQuotaCheck({ email, quota: 3 }, { statsStore });
  assert.equal((await view(reset)).canGenerate, true);
});

test("overlapping read-only quota checks share the worker call", async () => {
  const account = { email: "overlap@example.com", accessToken: jwt(3600) };
  const statsStore = createInMemoryStatsStore();
  let calls = 0;
  let finish;
  const response = new Promise(resolve => { finish = resolve; });
  const probe = () => probeAccountImageQuota(account, { statsStore, runWorker: () => { calls++; return response; } });
  const first = probe();
  const second = probe();
  finish({ ok: true, quota: 3 });
  assert.deepEqual((await Promise.all([first, second])).map(row => row.imageQuota), [3, 3]);
  assert.equal(calls, 1);
});

test("a depleted local estimate still generates directly without a blocking pre-check", async () => {
  const account = { email: "estimate@example.com", accessToken: jwt(3600) };
  const statsStore = createInMemoryStatsStore();
  await recordQuotaCheck({ email: account.email, quota: 1 }, { statsStore });
  await recordImageCall({ email: account.email, success: true }, { statsStore });
  const actions = [];
  const response = await poolFetch(CODEX_BASE + "/images/generations", {
    body: JSON.stringify({ model: "gpt-image-2", prompt: "tree" }),
  }, { read: async () => [account], statsStore, runWorker: async ({ action }) => {
    actions.push(action);
    return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
  } });
  assert.deepEqual(actions, ["generate_image"]);
  assert.equal(response.status, 200);
});

function findPython() {
  for (const cmd of process.platform === "win32" ? ["python", "python3"] : ["python3", "python"]) {
    const res = spawnSync(cmd, ["-c", "import sys;print(sys.version_info.major)"], { encoding: "utf8" });
    if (res.status === 0 && String(res.stdout).trim() === "3") return cmd;
  }
  return null;
}

test("image model catalog exposes Magpie host.js @ai-sdk/openai-compatible schema and capabilities", async () => {
  const cat = buildImageModelCatalog(CODEX_BASE);
  const img = cat[IMAGE_MODEL_ID];
  assert.equal(img.id, "gpt-image-2");
  assert.equal(img.api.id, "gpt-image-2");
  assert.equal(img.api.url, CODEX_BASE);
  assert.equal(img.api.npm, "@ai-sdk/openai-compatible");
  assert.equal(img.free, true);
  assert.deepEqual(img.cost, { input: 0, output: 0, cache: { read: 0, write: 0 } });
  assert.equal(img.capabilities.input.text, true);
  assert.equal(img.capabilities.input.image, true);
  assert.equal(img.capabilities.output.text, false);
  assert.equal(img.capabilities.output.image, true);
  assert.equal(img.attachment, true);

  // The 2.6 family must be exposed too, and only 2.6 supports animated GIF.
  const flags = ["gpt-image-2.6", "gpt-image-2.6-flare", "gpt-image-2.6-sunburst"];
  for (const id of flags) {
    const model = cat[id];
    assert.equal(model.id, id);
    assert.equal(model.api.npm, "@ai-sdk/openai-compatible");
    assert.equal(model.capabilities.output.image, true);
    assert.equal(model.capabilities.animated, true);
  }
  assert.equal(cat["gpt-image-2"].capabilities.animated, undefined);
  assert.equal(isImageModelId("plus-gpt-image-2.6"), true);

  // GIF output is accepted for 2.6 and rejected for the older model.
  const gif2 = await parseImageRequest("/backend-api/codex/images/generations", JSON.stringify({
    model: "gpt-image-2.6",
    prompt: "spinning coin",
    output_format: "gif",
    frame_count: 12,
    frame_duration_ms: 100,
  }));
  assert.equal(gif2.model, "gpt-image-2.6");
  assert.equal(gif2.output_format, "gif");
  assert.equal(gif2.frame_count, 12);
  assert.equal(gif2.frame_duration_ms, 100);
  await assert.rejects(
    parseImageRequest("/backend-api/codex/images/generations", JSON.stringify({
      model: "gpt-image-2",
      prompt: "spinning coin",
      output_format: "gif",
    })),
    (err) => err.status === 400 && /2\.6/.test(err.message),
  );
  await assert.rejects(
    parseImageRequest("/backend-api/codex/images/generations",
      JSON.stringify({ model: "gpt-image-9", prompt: "x" })),
    (err) => err.status === 400 && err.code === "model_not_found",
  );

  // Verify integrated discoverPoolModels keeps Codex text models on @ai-sdk/openai
  const models = await discoverPoolModels({
    read: async () => [{ email: "free@example.com", password: "p", totp: seed, accessToken: jwt(3600, "free@example.com") }],
    fetcher: async () => new Response(JSON.stringify({
      models: [{ slug: "gpt-5.6-luna", display_name: "GPT-5.6-Luna", visibility: "list" }],
    }), { status: 200, headers: { "content-type": "application/json" } }),
  });
  assert.equal(models["gpt-5.6-luna"].api.npm, "@ai-sdk/openai");
  assert.equal(Object.hasOwn(models, "gpt-image-2"), false);
});

test("TestModels chat/completions probe returns 400 pointing to Images API or Responses API", async () => {
  const imgProbe = await poolFetch(CODEX_BASE + "/chat/completions", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(imgProbe.status, 400);
  const imgJson = await imgProbe.json();
  assert.match(imgJson.error.message, /\/v1\/images\/generations/);
  assert.match(imgJson.error.message, /\/v1\/images\/edits/);

  const codexProbe = await poolFetch(CODEX_BASE + "/chat/completions", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-5.6-luna", messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(codexProbe.status, 400);
  const codexJson = await codexProbe.json();
  assert.match(codexJson.error.message, /\/v1\/responses/);
});

test("parseImageRequest parses both JSON generations and multipart/form-data edits with image[], mask, and markup", async () => {
  const gen = await parseImageRequest("/backend-api/codex/images/generations", JSON.stringify({
    model: "gpt-image-2",
    prompt: "a corgi in space",
    n: 2,
    size: "1024x1024",
    quality: "high",
    output_format: "webp",
    background: "transparent",
  }));
  assert.equal(gen.model, "gpt-image-2");
  assert.equal(gen.n, 2);
  assert.equal(gen.output_format, "webp");
  assert.equal(gen.background, "transparent");
  assert.deepEqual(gen.images, []);

  // Build real multipart/form-data payload using FormData + Response
  const fd = new FormData();
  fd.append("model", "gpt-image-2");
  fd.append("prompt", "add sunglasses");
  fd.append("n", "1");
  fd.append("image[]", new File([Buffer.from("png-bytes-1")], "photo.png", { type: "image/png" }));
  fd.append("mask", new File([Buffer.from("mask-bytes-1")], "mask.png", { type: "image/png" }));
  fd.append("markup", new File([Buffer.from("markup-bytes-1")], "markup.png", { type: "image/png" }));
  const multipartReq = new Request("https://chatgpt.com/backend-api/codex/images/edits", {
    method: "POST",
    body: fd,
  });
  const rawBuf = Buffer.from(await multipartReq.arrayBuffer());
  const contentType = multipartReq.headers.get("content-type");

  const edit = await parseImageRequest("/backend-api/codex/images/edits", rawBuf, { "content-type": contentType });
  assert.equal(edit.model, "gpt-image-2");
  assert.equal(edit.prompt, "add sunglasses");
  assert.equal(edit.images.length, 2);
  assert.equal(edit.images[0].filename, "photo.png");
  assert.equal(edit.images[1].filename, "markup.png");
  assert.equal(edit.masks.length, 1);
  assert.equal(edit.masks[0].filename, "mask.png");

  // Remote image URL in JSON edits is rejected with 400
  await assert.rejects(
    parseImageRequest("/backend-api/codex/images/edits", JSON.stringify({
      prompt: "edit",
      image: "https://attacker.invalid/secret.png",
    })),
    (err) => err.status === 400,
  );
});

test("partial images are delivered in request order through generations and edits", async () => {
  const read = async () => [{ email: "owner@example.com", accessToken: jwt(3600, "owner@example.com") }];
  for (const endpoint of ["generations", "edits"]) {
    const statsStore = createInMemoryStatsStore();
    await recordQuotaCheck({ email: "owner@example.com", quota: 9, hasImageLimit: true }, { statsStore });
    const body = { model: IMAGE_MODEL_ID, prompt: "fixtures", n: 3 };
    if (endpoint === "edits") body.image = Buffer.from("reference").toString("base64");
    const calls = [];
    let completeFirst;
    const first = new Promise((done) => { completeFirst = done; });
    const response = await poolFetch(`${CODEX_BASE}/images/${endpoint}`, {
      method: "POST", body: JSON.stringify(body),
    }, {
      read, statsStore,
      runWorker: async (payload, { itemIndex }) => {
        const index = itemIndex ?? calls.length;
        calls.push(index);
        assert.equal(payload.images.length, endpoint === "edits" ? 1 : 0);
        if (index === 2) {
          return { ok: false, submission: "possibly_submitted", http_status: 504, error_code: "worker_timeout" };
        }
        if (index === 0) await first;
        else completeFirst();
        return { ok: true, created: 32 + index, data: [{ b64_json: Buffer.from(String(index)).toString("base64") }] };
      },
    });
    const result = await response.json();
    assert.equal(response.status, 200, JSON.stringify(result));
    assert.deepEqual(result.data.map(({ b64_json }) => Buffer.from(b64_json, "base64").toString()), ["0", "1"]);
    assert.equal(result.created, 32);
    assert.equal(result.usage.output_tokens, 2048);
    assert.deepEqual(calls.sort(), [0, 1, 2]);
  }
});

test("worker 502 failure fails over across remaining pooled accounts", async () => {
  const accounts = ["first", "second"].map((name) => ({ email: `${name}@example.com`, accessToken: jwt(3600, `${name}@example.com`) }));
  let calls = 0;
  const okRes = await executeWebImageGeneration({
    accounts,
    request: { prompt: "fixture", n: 1 },
    runWorker: async () => {
      calls++;
      if (calls === 1) return { ok: false, http_status: 502, error_code: "worker_crashed" };
      return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
    },
  });
  assert.equal(calls, 2);
  assert.equal(okRes.data.length, 1);

  let failCalls = 0;
  await assert.rejects(executeWebImageGeneration({
    accounts,
    request: { prompt: "fixture", n: 1 },
    runWorker: async () => {
      failCalls++;
      return { ok: false, http_status: 502, error_code: "worker_crashed" };
    },
  }), (err) => err.status === 502);
  assert.equal(failCalls, 2);
});

test("batch policy rejection prevents delivery even when a sibling finished first", async () => {
  let calls = 0;
  await assert.rejects(executeWebImageGeneration({
    accounts: [{ email: "owner@example.com", accessToken: jwt(3600, "owner@example.com") }],
    request: { prompt: "fixture", n: 3 },
    runWorker: async () => {
      const index = calls++;
      if (index === 1) {
        await new Promise((done) => setImmediate(done));
        return { ok: false, http_status: 400, error_code: "content_policy_violation" };
      }
      return { ok: true, data: [{ b64_json: "YQ==" }] };
    },
  }), (err) => err.status === 400 && err.code === "content_policy_violation");
  assert.equal(calls, 3);
});

async function measuredStore(...accounts) {
  const statsStore = createInMemoryStatsStore();
  for (const { email } of accounts) await recordQuotaCheck({ email, quota: 3 }, { statsStore });
  return statsStore;
}

test("user image request with unknown quota uses prior image success", async () => {
  const account = { email: "verified@example.com", accessToken: jwt(3600) };
  const statsStore = createInMemoryStatsStore();
  await recordImageCall({ email: account.email, success: true }, { statsStore });
  await recordQuotaCheck({ email: account.email, quota: null }, { statsStore });
  let calls = 0;
  const response = await poolFetch(CODEX_BASE + "/images/generations", {
    body: JSON.stringify({ model: "gpt-image-2", prompt: "tree" }),
  }, { read: async () => [account], statsStore, runWorker: async () => {
    calls++;
    return { ok: true, data: [{ b64_json: "AAA" }] };
  } });
  assert.equal(response.status, 200);
  assert.equal(calls, 1);
});

test("content policy refusal (400) stops immediately without burning remaining pooled accounts", async () => {
  const acc1 = { email: "a@example.com", password: "p", totp: seed, accessToken: jwt(3600, "a@example.com") };
  const acc2 = { email: "b@example.com", password: "p", totp: seed, accessToken: jwt(3600, "b@example.com") };
  let workerCalls = 0;

  const res = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "blocked prompt" }),
  }, {
    read: async () => [acc1, acc2],
    statsStore: await measuredStore(acc1, acc2),
    runWorker: async () => {
      workerCalls++;
      return {
        ok: false,
        http_status: 400,
        error_code: "content_policy_violation",
        error: "Rejected by safety system",
      };
    },
  });

  assert.equal(res.status, 400);
  assert.equal(workerCalls, 1);
  const json = await res.json();
  assert.equal(json.error.code, "content_policy_violation");
});

/**
 * The Free-plan image cap arrives as ordinary assistant text ("你已达到 Free 套餐
 * 的图像生成请求上限…暂时不能生成这张图片"). It shares wording with real policy
 * replies, so it used to be reported as content_policy_violation — a fatal 400 —
 * which stopped failover and left the exhausted account leading the queue.
 */
const QUOTA_NOTICE =
  "你已达到 Free 套餐的图像生成请求上限。上限将在 23小时 后重置，届时可创建更多图像。" +
  " 目前无法调用图像生成工具，因此暂时不能生成这张 1024×1024 图片。";

test("image quota exhaustion fails over to next pooled account and succeeds", async () => {
  const acc1 = { email: "a@example.com", password: "p", totp: seed, accessToken: jwt(3600, "a@example.com") };
  const acc2 = { email: "b@example.com", password: "p", totp: seed, accessToken: jwt(3600, "b@example.com") };
  // Stub by call order: account rotation is module-global, so which account is
  // tried first depends on prior tests.
  const outcomes = [];
  let calls = 0;

  const res = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "a cat" }),
  }, {
    read: async () => [acc1, acc2],
    statsStore: await measuredStore(acc1, acc2),
    statsFile: null,
    runWorker: async () => {
      calls++;
      if (calls === 1) {
        return {
          ok: false,
          http_status: 429,
          error_code: "rate_limited",
          error: QUOTA_NOTICE,
          retry_after: 82800,
        };
      }
      return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
    },
    onAccountResult: (evt) => outcomes.push({
      email: evt.account.email, rateLimited: evt.rateLimited, httpStatus: evt.httpStatus,
    }),
  });

  assert.equal(res.status, 200);
  assert.equal(calls, 2);
});

test("an explicit policy decision takes precedence over quota-like wording", async () => {
  const acc1 = { email: "a@example.com", password: "p", totp: seed, accessToken: jwt(3600, "a@example.com") };
  const acc2 = { email: "b@example.com", password: "p", totp: seed, accessToken: jwt(3600, "b@example.com") };
  let calls = 0;

  const res = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "a cat" }),
  }, {
    read: async () => [acc1, acc2],
    statsStore: await measuredStore(acc1, acc2),
    statsFile: null,
    runWorker: async () => {
      calls++;
      if (calls === 1) {
        return { ok: false, http_status: 400, error_code: "content_policy_violation", error: QUOTA_NOTICE };
      }
      return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
    },
  });

  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, "content_policy_violation");
  assert.equal(calls, 1);
});

test("quota exhaustion is reported to the pool as rate-limited with its reset time", async () => {
  const acc1 = { email: "a@example.com", password: "p", totp: seed, accessToken: jwt(3600, "a@example.com") };
  const acc2 = { email: "b@example.com", password: "p", totp: seed, accessToken: jwt(3600, "b@example.com") };
  const outcomes = [];
  let calls = 0;

  await assert.rejects(executeWebImageGeneration({
    accounts: [acc1, acc2],
    request: { prompt: "a cat", model: "gpt-image-2", n: 1 },
    runWorker: async () => {
      calls++;
      return { ok: false, http_status: 400, error_code: "upstream_bad_request", error: QUOTA_NOTICE };
    },
    onAccountResult: (evt) => outcomes.push({
      rateLimited: evt.rateLimited, httpStatus: evt.httpStatus, retryAfter: evt.retryAfter,
    }),
  }), (err) => err.status === 429 && err.retryAfter === 82800);

  assert.equal(calls, 2);
  assert.equal(outcomes.length, 2);
  assert.equal(outcomes[0].rateLimited, true);
  assert.equal(outcomes[0].httpStatus, 429);
  // "23小时 后重置" must be parsed so the account is parked for that long.
  assert.equal(outcomes[0].retryAfter, 82800);
  assert.equal(outcomes[1].rateLimited, true);
  assert.equal(outcomes[1].httpStatus, 429);
  assert.equal(outcomes[1].retryAfter, 82800);
});

test("a genuine content-policy 400 still stops without burning the remaining accounts", async () => {
  const acc1 = { email: "a@example.com", password: "p", totp: seed, accessToken: jwt(3600, "a@example.com") };
  const acc2 = { email: "b@example.com", password: "p", totp: seed, accessToken: jwt(3600, "b@example.com") };
  let workerCalls = 0;

  const res = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "blocked prompt" }),
  }, {
    read: async () => [acc1, acc2],
    statsStore: await measuredStore(acc1, acc2),
    statsFile: null,
    runWorker: async () => {
      workerCalls++;
      return {
        ok: false,
        http_status: 400,
        error_code: "content_policy_violation",
        error: "非常抱歉，生成的图片可能违反了我们的内容政策。",
      };
    },
  });

  assert.equal(res.status, 400);
  assert.equal(workerCalls, 1);
});

test("a rate-limited account is parked until its reset instead of leading the queue", async () => {
  const store = createInMemoryStatsStore();
  const tag = accountSlotTag("a@example.com");
  store.state.accounts[tag] = {
    imageQuota: 17, hasImageLimit: true, planType: "free", limitedUntil: null,
  };

  // No retry_after at all: the account must still receive a cool-down, or it
  // stays "available" and every request hits it first.
  await recordImageCall(
    { email: "a@example.com", success: false, rateLimited: true, retryAfter: null, error: QUOTA_NOTICE },
    { statsStore: store },
  );
  const noRetry = await readPoolStats({ statsStore: store });
  assert.equal(noRetry.accounts[tag].imageQuota, 0);
  assert.equal(isAccountRateLimited("a@example.com", noRetry), true);

  // An explicit reset time is honoured.
  await recordImageCall(
    { email: "a@example.com", success: false, rateLimited: true, retryAfter: 82800 },
    { statsStore: store },
  );
  const withRetry = await readPoolStats({ statsStore: store });
  const seconds = (Date.parse(withRetry.accounts[tag].limitedUntil) - Date.now()) / 1000;
  assert.ok(Math.abs(seconds - 82800) < 10, `expected ~82800s, got ${seconds}`);

  // Once the reset passes, the slot is usable again.
  const later = Date.now() + 24 * 3600 * 1000;
  assert.equal(isAccountRateLimited("a@example.com", withRetry, { nowMs: later }), false);
});

test("pool events log records the attempt without leaking emails or tokens", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gptfree-events-"));
  const eventsFile = join(dir, "pool-events.jsonl");
  setPoolEventsFile(eventsFile);
  try {
    const acc1 = { email: "person@example.com", password: "p", totp: seed, accessToken: jwt(3600, "person@example.com") };
    const acc2 = { email: "other@example.com", password: "p", totp: seed, accessToken: jwt(3600, "other@example.com") };
    const statsStore = await measuredStore(acc1, acc2);

    await poolFetch(CODEX_BASE + "/images/generations", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-image-2", prompt: "a cat" }),
    }, {
      read: async () => [acc1, acc2],
      statsStore,
      statsFile: null,
      runWorker: async () => ({
        ok: false, http_status: 429, error_code: "rate_limited",
        error: QUOTA_NOTICE, retry_after: 82800,
      }),
    });

    const text = await readFile(eventsFile, "utf8");
    const lines = text.trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(lines.length, 2);
    assert.deepEqual((await readDailyImageStats({ statsStore, eventsFile })).totals, { success: 0, failed: 2 });
    assert.equal(lines[0].event, "image_call");
    assert.equal(lines[0].rateLimited, true);
    assert.equal(lines[0].status, 429);
    assert.ok(lines[0].slot.startsWith("s"), "slot should be the hashed tag");
    // Nothing identifying may reach disk.
    assert.ok(!text.includes("@"), "log must not contain email addresses");
    assert.ok(!text.includes("eyJ"), "log must not contain tokens");
  } finally {
    setPoolEventsFile(null);
    await rm(dir, { recursive: true, force: true });
  }
});

test("GPTFreePoolPlugin loader wires poolSlot into poolFetch for /images/edits", async () => {  const plug = await GPTFreePoolPlugin();
  const auth = buildSlotAuthBody("slot@example.com");
  const loaderOpts = await plug.auth.loader(async () => auth);
  assert.equal(loaderOpts.baseURL, CODEX_BASE);
  // Calling loader fetch with an invalid URL still goes through poolFetch validation
  await assert.rejects(loaderOpts.fetch("https://attacker.invalid/images/generations"), /only forwards/);
});

test("runWebImageWorker supports real Python IPC, Chinese UTF-8 payloads, and AbortSignal cancellation", {
  skip: !findPython(),
}, async () => {
  const pythonCmd = findPython();
  const tmp = await mkdtemp(join(tmpdir(), "gptfree-py-worker-"));
  try {
    // 1. Real image_worker.py clean JSON validation on missing prompt (with UTF-8 Chinese text)
    const badPromptRes = await runWebImageWorker(
      { action: "generate_image", access_token: "tok", prompt: "   " },
      { python: async () => pythonCmd },
    );
    assert.equal(badPromptRes.ok, false);
    assert.equal(badPromptRes.http_status, 400);

    // 2. AbortSignal immediately terminates a long-running Python worker process
    const sleepScript = join(tmp, "slow_worker.py");
    await writeFile(sleepScript, "import sys, time\ntime.sleep(30)\n", "utf8");
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 80);
    await assert.rejects(
      runWebImageWorker(
        { action: "generate_image", prompt: "一只可爱的橘猫" },
        { python: async () => pythonCmd, workerPath: sleepScript, signal: ac.signal },
      ),
      (err) => err.name === "AbortError",
    );
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("executeWebImageGeneration stops rotating once maxTotalMs budget is exhausted", async () => {
  const accounts = [1, 2, 3, 4].map((n) => ({
    email: `u${n}@example.com`,
    password: "p",
    totp: seed,
    accessToken: jwt(3600, `u${n}@example.com`),
  }));
  let calls = 0;
  await assert.rejects(
    executeWebImageGeneration({
      accounts,
      request: { model: IMAGE_MODEL_ID, prompt: "cat", n: 1 },
      reauthenticate: async (a) => a,
      maxTotalMs: 20,
      runWorker: async () => {
        calls++;
        await new Promise((r) => setTimeout(r, 35));
        return { ok: false, http_status: 502, error_code: "upstream_error", error: "transient glitch" };
      },
    }),
    (err) => err.status === 502,
  );
  assert.equal(calls, 1);
});

test("pool-stats persists atomically without raw emails, JWTs or URLs and tracks cooldowns", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gptfree-stats-"));
  const statsFile = join(dir, "pool-stats.json");
  const email = "secret-owner@example.com";
  const secretJwt = jwt(3600, email);
  try {
    await recordQuotaCheck({
      email,
      quota: 9,
      restoreAt: null,
      hasImageLimit: true,
      planType: "free",
    }, { statsFile });
    await recordQuotaCheck({
      email: "broken@example.com",
      error: `Failed fetching https://chatgpt.com/backend-api?tok=${secretJwt} for ${email}`,
    }, { statsFile });

    const raw = await readFile(statsFile, "utf8");
    assert(!raw.includes(email));
    assert(!raw.includes("broken@example.com"));
    assert(!raw.includes(secretJwt));
    assert(!raw.includes("https://chatgpt.com"));
    assert(raw.includes(accountSlotTag(email)));

    const stats = await readPoolStats({ statsFile });
    const rows = [
      { email, accessToken: secretJwt },
      { email: "broken@example.com", accessToken: jwt(3600, "broken@example.com") },
      { email: "unchecked@example.com", accessToken: jwt(3600, "unchecked@example.com") },
    ];
    const summary = summarizePoolStats(rows, stats);
    assert.equal(summary.quotaStats.total, 3);
    assert.equal(summary.quotaStats.active, 1);
    assert.equal(summary.quotaStats.errored, 1);
    assert.equal(summary.quotaStats.unchecked, 1);
    assert.equal(summary.quotaStats.totalQuota, 9);
    assert.equal(summary.accounts[0].planType, "free");
    assert.equal(summary.accounts[1].quotaStatus, "error");
    assert(!JSON.stringify(summary).includes("secret-owner@example.com"));

    // Rate-limit expiry behavior
    const pastIso = new Date(Date.now() - 60_000).toISOString();
    const futureIso = new Date(Date.now() + 60_000).toISOString();
    const store = createInMemoryStatsStore();
    await recordQuotaCheck({ email, quota: 0, restoreAt: pastIso }, { statsStore: store });
    const s1 = await readPoolStats({ statsStore: store });
    assert.equal(isAccountRateLimited(email, s1), false);
    await recordQuotaCheck({ email, quota: 0, restoreAt: futureIso }, { statsStore: store });
    const s2 = await readPoolStats({ statsStore: store });
    assert.equal(isAccountRateLimited(email, s2), true);
    assert(!sanitizeStatsMessage("err https://example.com user@test.com").includes("https://"));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("probeAccountImageQuota & refreshPoolAccount report 401 without renewing and respect quotaOnly", async () => {
  const acc = { email: "probe@example.com", password: "p", totp: seed, accessToken: jwt(3600, "probe@example.com") };
  const renewedToken = jwt(3600, "probe@example.com") + "fresh";
  const store = createInMemoryStatsStore();

  let workerCalls = 0;
  const probeRes = await probeAccountImageQuota(acc, {
    statsStore: store,
    reauthenticate: async (a) => ({ ...a, accessToken: renewedToken }),
    runWorker: async (payload) => {
      assert.equal(payload.action, "check_image_quota");
      workerCalls++;
      if (workerCalls === 1) {
        return { ok: false, http_status: 401, error_code: "unauthorized", error: "expired" };
      }
      assert.equal(payload.access_token, renewedToken);
      return { ok: true, quota: 14, restore_at: null, has_image_limit: true, plan_type: "plus" };
    },
  });
  assert.equal(probeRes.ok, false);
  assert.equal(workerCalls, 1);
  assert.equal(probeRes.renewed, false);
  assert.equal(probeRes.imageQuota, null);

  const direct = await checkWebImageQuota({ accessToken: "" });
  assert.equal(direct.ok, false);
  assert.equal(direct.http_status, 401);

  await recordWebAuthorization(acc.email, { statsStore: store });
  let verifyCalls = 0;
  const quotaOnlyRes = await refreshPoolAccount(
    { ...acc, accessToken: renewedToken },
    {
      quotaOnly: true,
      statsStore: store,
      verify: async () => { verifyCalls++; return { accepted: true }; },
      runWorker: async () => ({ ok: true, quota: 11, restore_at: null, has_image_limit: true, plan_type: "free" }),
    },
  );
  assert.equal(verifyCalls, 0);
  assert.equal(quotaOnlyRes.quotaOk, true);
  assert.equal(quotaOnlyRes.imageQuota, 11);
});

test("refreshPoolAccount and manual quota probe clear stale requiresAuthorization lock", async () => {
  const acc = { email: "unlock@example.com", password: "p", totp: seed, accessToken: jwt(-60, "unlock@example.com") };
  const freshToken = jwt(3600, "unlock@example.com");
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email: acc.email, error: "unauthorized", httpStatus: 401 }, { statsStore: store });
  assert.equal((await readPoolStats({ statsStore: store })).accounts[accountSlotTag(acc.email)].requiresAuthorization, true);

  let workerCalls = 0;
  const refreshed = await refreshPoolAccount(acc, {
    includeQuota: true,
    statsStore: store,
    verify: async () => ({ accepted: false }),
    reauthenticate: async (a) => ({ ...a, accessToken: freshToken }),
    runWorker: async (payload) => {
      workerCalls++;
      assert.equal(payload.access_token, freshToken);
      return { ok: true, quota: 25, restore_at: null, has_image_limit: true, plan_type: "free" };
    },
  });
  assert.equal(refreshed.ok, true);
  assert.equal(refreshed.renewed, true);
  assert.equal(refreshed.quotaOk, true);
  assert.equal(refreshed.imageQuota, 25);
  assert.equal(workerCalls, 1);
  assert.equal(deriveImageAvailability({ ...acc, accessToken: freshToken }, await readPoolStats({ statsStore: store })).state, "available");

  // Re-lock with 401: background sweep skips worker, while manual probe tests upstream and unlocks.
  await recordQuotaCheck({ email: acc.email, error: "unauthorized", httpStatus: 401 }, { statsStore: store });
  let sweepCalls = 0;
  const sweepRes = await probeAccountImageQuota({ ...acc, accessToken: freshToken }, {
    source: "sweep",
    statsStore: store,
    runWorker: async () => { sweepCalls++; return { ok: true, quota: 20 }; },
  });
  assert.equal(sweepRes.ok, false);
  assert.equal(sweepCalls, 0);

  let manualCalls = 0;
  const manualRes = await probeAccountImageQuota({ ...acc, accessToken: freshToken }, {
    source: "manual",
    statsStore: store,
    runWorker: async () => { manualCalls++; return { ok: true, quota: 20, has_image_limit: true, plan_type: "free" }; },
  });
  assert.equal(manualRes.ok, true);
  assert.equal(manualRes.imageQuota, 20);
  assert.equal(manualCalls, 1);
  assert.equal((await readPoolStats({ statsStore: store })).accounts[accountSlotTag(acc.email)].requiresAuthorization, false);
});

test("poolFetch records one denial and gates the next user request", async () => {
  const accA = { email: "slotA@example.com", password: "p", totp: seed, accessToken: jwt(3600, "slotA@example.com") };
  const accB = { email: "slotB@example.com", password: "p", totp: seed, accessToken: jwt(3600, "slotB@example.com") };
  const slotA = accountSlotTag(accA.email);
  const store = createInMemoryStatsStore();

  await recordQuotaCheck({ email: accA.email, quota: 5, hasImageLimit: true }, { statsStore: store });
  await recordQuotaCheck({ email: accB.email, quota: 5, hasImageLimit: true }, { statsStore: store });

  const firstRes = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "neon owl" }),
  }, {
    read: async () => [accA, accB],
    preferredSlot: slotA,
    statsStore: store,
    runWorker: async (payload) => {
      if (payload.access_token === accA.accessToken) {
        return { ok: false, http_status: 429, error_code: "rate_limited", retry_after: 1200 };
      }
      return {
        ok: true,
        created: 1731150000,
        data: [{ b64_json: Buffer.from("png1").toString("base64"), media_type: "image/png" }],
      };
    },
  });
  assert.equal(firstRes.status, 200);
  const sAfterFirst = summarizePoolStats([accA, accB], await readPoolStats({ statsStore: store }));
  assert.equal(sAfterFirst.quotaStats.limited, 1);
  assert.equal(sAfterFirst.quotaStats.active, 1);
  assert.equal(sAfterFirst.quotaStats.totalQuota, 4);
  assert.equal(sAfterFirst.quotaStats.totalSuccess, 1);
  assert.equal(sAfterFirst.quotaStats.totalFail, 1);

  // Call 2: even if preferredSlot points to rate-limited A, non-limited B is tried FIRST!
  const callOrder = [];
  const secondRes = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "blue sky" }),
  }, {
    read: async () => [accA, accB],
    preferredSlot: slotA,
    statsStore: store,
    runWorker: async (payload) => {
      callOrder.push(payload.access_token);
      return {
        ok: true,
        created: 1731150001,
        data: [{ b64_json: Buffer.from("png2").toString("base64"), media_type: "image/png" }],
      };
    },
  });
  assert.equal(secondRes.status, 200);
  assert.deepEqual(callOrder, [accB.accessToken]);
  const sAfterSecond = summarizePoolStats([accA, accB], await readPoolStats({ statsStore: store }));
  assert.equal(sAfterSecond.quotaStats.totalQuota, 3);
  assert.equal(sAfterSecond.quotaStats.totalSuccess, 2);
});


test("non-429 auth and 504 timeout failures trigger brief cooldown and deprioritization, cleared on success", async () => {
  const store = createInMemoryStatsStore();
  const badAuth = { email: "badauth@example.com", password: "p", totp: seed, accessToken: jwt(3600, "badauth@example.com") };
  const flaky = { email: "flaky@example.com", password: "p", totp: seed, accessToken: jwt(3600, "flaky@example.com") };
  const healthy = { email: "good@example.com", password: "p", totp: seed, accessToken: jwt(3600, "good@example.com") };

  await recordImageCall(
    { email: badAuth.email, success: false, httpStatus: 401, error: "mfa_verify_failed_403" },
    { statsStore: store },
  );
  await recordImageCall(
    { email: flaky.email, success: false, httpStatus: 504, error: "timeout" },
    { statsStore: store },
  );

  let stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountCoolingDown(flaky.email, stats), true);
  assert.equal(stats.accounts[accountSlotTag(badAuth.email)].consecutiveFails, 1);
  assert.equal(isAccountUnavailable(badAuth.email, stats), false);
  assert.equal(isAccountUnavailable(healthy.email, stats), false);

  const ordered = rotateAccountsForTest([badAuth, flaky, healthy], stats, {
    strategy: "roundRobin",
    skipRateLimited: true,
  });
  assert.equal(ordered[0].email, healthy.email);

  // A subsequent success clears active cooldown and resets consecutive fails.
  await recordImageCall({ email: flaky.email, success: true, count: 1 }, { statsStore: store });
  stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountCoolingDown(flaky.email, stats), false);
  assert.equal(stats.accounts[accountSlotTag(flaky.email)].consecutiveFails, 0);
});

test("poolFetch tracks in-flight slots and passes bounded poll_timeout_secs", async () => {
  const accA = { email: "inflightA@example.com", password: "p", totp: seed, accessToken: jwt(3600, "inflightA@example.com") };
  const accB = { email: "inflightB@example.com", password: "p", totp: seed, accessToken: jwt(3600, "inflightB@example.com") };
  const seen = [];
  let inFlightDuringCall = 0;

  const res = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2.6", prompt: "test load balance" }),
  }, {
    read: async () => [accA, accB],
    statsStore: await measuredStore(accA, accB),
    runWorker: async (payload, opts) => {
      const email = payload.access_token === accA.accessToken ? accA.email : accB.email;
      inFlightDuringCall = getInFlightImageCount(email);
      seen.push({ email, poll_timeout_secs: payload.poll_timeout_secs, timeout: opts.timeout });
      return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
    },
  });

  assert.equal(res.status, 200);
  assert.equal(inFlightDuringCall, 1);
  assert.equal(getInFlightImageCount(accA.email), 0);
  assert.equal(getInFlightImageCount(accB.email), 0);
  assert.ok(seen[0].poll_timeout_secs >= 60 && seen[0].poll_timeout_secs <= 150);
  assert.ok(seen[0].timeout > 0 && seen[0].timeout <= 185_000);
});

test("createPythonWorkerPool reuses persistent Python worker processes and enforces maxWorkers", {
  skip: !findPython(),
}, async () => {
  const pythonCmd = findPython();
  const tmp = await mkdtemp(join(tmpdir(), "gptfree-pool-daemon-"));
  const daemonScript = join(tmp, "echo_daemon.py");
  await writeFile(
    daemonScript,
    "import json, os, sys, time\n" +
      "while True:\n" +
      "  line = sys.stdin.buffer.readline()\n" +
      "  if not line: break\n" +
      "  req = json.loads(line.decode('utf-8'))\n" +
      "  if req.get('sleep'): time.sleep(req['sleep'])\n" +
      "  sys.stdout.buffer.write((json.dumps({'ok': True, 'pid': os.getpid(), 'id': req.get('id')}) + '\\n').encode('utf-8'))\n" +
      "  sys.stdout.buffer.flush()\n",
    "utf8",
  );
  const pool = createPythonWorkerPool({
    python: async () => pythonCmd,
    workerPath: daemonScript,
    maxWorkers: 2,
    idleTtlMs: 5000,
    maxJobsPerWorker: 10,
  });
  try {
    // 1. Sequential reuse hits the same PID
    const r1 = await pool.run({ id: 1 });
    const r2 = await pool.run({ id: 2 });
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    assert.equal(r1.pid, r2.pid);

    // 2. Concurrent burst of 4 jobs shares at most 2 worker PIDs
    const burst = await Promise.all([1, 2, 3, 4].map((id) => pool.run({ id, sleep: 0.05 })));
    const pids = new Set(burst.map((b) => b.pid));
    assert.ok(pids.size <= 2, `expected <= 2 PIDs, got ${pids.size}`);
  } finally {
    pool.destroyAll();
    await rm(tmp, { recursive: true, force: true });
  }
});

test("runtime account_deactivated during image reauth isolates the banned account immediately", async () => {
  const banned = { email: "deadban@example.com", password: "p", totp: seed, accessToken: jwt(-60, "deadban@example.com") };
  const healthy = { email: "goodok@example.com", password: "p", totp: seed, accessToken: jwt(3600, "goodok@example.com") };
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email: healthy.email, quota: 10, hasImageLimit: true }, { statsStore: store });

  let bannedReauthAttempts = 0;
  const runRequest = () => poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "sunset" }),
  }, {
    read: async () => [banned, healthy],
    preferredSlot: accountSlotTag(banned.email),
    statsStore: store,
    reauthenticate: async (acc) => {
      if (acc.email === banned.email) {
        bannedReauthAttempts++;
        throw new Error("DSH HTTP 授权未完成（account_deactivated）");
      }
      return acc;
    },
    runWorker: async (payload) => {
      assert.equal(payload.access_token, healthy.accessToken);
      return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
    },
  });

  // First call: banned expires -> reauth returns account_deactivated -> marks deactivated & fails over to healthy.
  const r1 = await runRequest();
  assert.equal(r1.status, 200);
  // Wait: banned was in fallback while healthy was in primary; force banned as only expired account first to trigger reauth!
  const soloStore = createInMemoryStatsStore();
  let soloReauth = 0;
  const soloReq = () => poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "sunset" }),
  }, {
    read: async () => [banned],
    statsStore: soloStore,
    reauthenticate: async () => {
      soloReauth++;
      throw new Error("DSH HTTP 授权未完成（account_deactivated）");
    },
    runWorker: async () => { throw new Error("should not reach worker"); },
  });
  const s1 = await soloReq();
  assert.equal(s1.status, 403);
  assert.equal(soloReauth, 1);
  assert.equal((await readPoolStats({ statsStore: soloStore })).accounts[accountSlotTag(banned.email)].deactivated, true);

  // Second call: deactivated account is completely isolated before even attempting reauth!
  const s2 = await soloReq();
  assert.equal(s2.status, 401);
  assert.equal(soloReauth, 1);
});

test("multiplexed createPythonWorkerPool executes concurrent jobs on a single Python PID", async () => {
  const pythonCmd = process.platform === "win32" ? "python" : "python3";
  if (spawnSync(pythonCmd, ["--version"]).status !== 0) return;
  const tmp = await mkdtemp(join(tmpdir(), "gptfree-mux-"));
  const muxScript = join(tmp, "mux_daemon.py");
  await writeFile(
    muxScript,
    "import concurrent.futures, json, os, sys, threading, time\n" +
      "lock = threading.Lock()\n" +
      "def handle(req):\n" +
      "  rid = req.pop('_req_id', None)\n" +
      "  time.sleep(req.get('sleep', 0))\n" +
      "  frame = {'ok': True, 'pid': os.getpid(), 'id': req.get('id')}\n" +
      "  if rid is not None: frame['_req_id'] = rid\n" +
      "  with lock:\n" +
      "    sys.stdout.buffer.write((json.dumps(frame) + '\\n').encode('utf-8'))\n" +
      "    sys.stdout.buffer.flush()\n" +
      "with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:\n" +
      "  for line in sys.stdin.buffer:\n" +
      "    if not line.strip(): continue\n" +
      "    ex.submit(handle, json.loads(line.decode('utf-8')))\n",
    "utf8",
  );
  const pool = createPythonWorkerPool({
    python: async () => pythonCmd,
    workerPath: muxScript,
    maxWorkers: 1,
    maxConcurrencyPerWorker: 4,
    idleTtlMs: 5000,
    maxJobsPerWorker: 20,
  });
  try {
    const t0 = Date.now();
    const results = await Promise.all([1, 2, 3, 4].map((id) => pool.run({ id, sleep: 0.12 })));
    const elapsed = Date.now() - t0;
    assert.deepEqual(results.map((r) => r.id), [1, 2, 3, 4]);
    const pids = new Set(results.map((r) => r.pid));
    assert.equal(pids.size, 1, `expected 1 multiplexed PID, got ${pids.size}`);
    assert.ok(elapsed < 420, `expected parallel execution (<420ms), took ${elapsed}ms`);
    const st = pool.stats();
    assert.equal(st.maxConcurrencyPerWorker, 4);
    assert.equal(st.totalCapacity, 4);
  } finally {
    pool.destroyAll();
    await rm(tmp, { recursive: true, force: true });
  }
});

test("multiplexed pool sends _cancel_id on abort without killing sibling in-flight jobs", async () => {
  const pythonCmd = process.platform === "win32" ? "python" : "python3";
  if (spawnSync(pythonCmd, ["--version"]).status !== 0) return;
  const tmp = await mkdtemp(join(tmpdir(), "gptfree-mux-cancel-"));
  const muxScript = join(tmp, "mux_cancel.py");
  await writeFile(
    muxScript,
    "import concurrent.futures, json, os, sys, threading\n" +
      "lock = threading.Lock()\n" +
      "cancels = {}\n" +
      "def handle(req, ev):\n" +
      "  rid = req.pop('_req_id', None)\n" +
      "  ev.wait(req.get('sleep', 0))\n" +
      "  if ev.is_set(): return\n" +
      "  frame = {'ok': True, 'pid': os.getpid(), 'id': req.get('id'), 'cancelled_seen': req.get('id') == 2 and len(cancels) >= 0}\n" +
      "  if rid is not None: frame['_req_id'] = rid\n" +
      "  with lock:\n" +
      "    sys.stdout.buffer.write((json.dumps(frame) + '\\n').encode('utf-8'))\n" +
      "    sys.stdout.buffer.flush()\n" +
      "with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:\n" +
      "  for line in sys.stdin.buffer:\n" +
      "    if not line.strip(): continue\n" +
      "    data = json.loads(line.decode('utf-8'))\n" +
      "    cid = data.get('_cancel_id')\n" +
      "    if cid:\n" +
      "      ev = cancels.get(cid)\n" +
      "      if ev: ev.set()\n" +
      "      continue\n" +
      "    rid = data.get('_req_id')\n" +
      "    ev = threading.Event()\n" +
      "    if rid: cancels[rid] = ev\n" +
      "    ex.submit(handle, data, ev)\n",
    "utf8",
  );
  const pool = createPythonWorkerPool({
    python: async () => pythonCmd,
    workerPath: muxScript,
    maxWorkers: 1,
    maxConcurrencyPerWorker: 4,
    idleTtlMs: 5000,
    maxJobsPerWorker: 20,
  });
  try {
    const ac = new AbortController();
    const slow = pool.run({ id: 1, sleep: 3.0 }, { signal: ac.signal });
    const sibling = pool.run({ id: 2, sleep: 0.15 });
    setTimeout(() => ac.abort(), 40);
    await assert.rejects(slow, /aborted/i);
    const sibRes = await sibling;
    assert.equal(sibRes.ok, true);
    assert.equal(sibRes.id, 2);
  } finally {
    pool.destroyAll();
    await rm(tmp, { recursive: true, force: true });
  }
});

