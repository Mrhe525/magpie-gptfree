import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { CODEX_BASE, discoverPoolModels, poolFetch } from "../lib/codex-pool.mjs";
import { catalogDiagnostics } from "../lib/gui-service.mjs";
import { IMAGE_MODEL_IDS } from "../lib/chatgpt-web-image.mjs";
import { forgetCapabilities } from "../lib/pool-capabilities.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";
import { createInMemoryStatsStore, readPoolStats, recordImageCall, recordQuotaCheck } from "../lib/pool-stats.mjs";
import { upsertPool } from "../lib/pool-vault.mjs";

const email = "catalog@example.invalid";
const token = `e30.${Buffer.from(JSON.stringify({ email, exp: 4102444800 })).toString("base64url")}.fixture`;
const account = { email, accessToken: token, password: "", totp: "" };
const read = async () => [account];
const fetcher = async () => new Response(null, { status: 403 });

test("fresh Magpie provider catalog uses local quota, then restores only successful model names and channel rejection", async t => {
  t.after(() => forgetCapabilities(email));
  const root = await mkdtemp(join(process.cwd(), ".catalog-test-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const originalHome = process.env.MAGPIE_GPTFREE_HOME;
  process.env.MAGPIE_GPTFREE_HOME = root;
  t.after(() => {
    if (originalHome === undefined) delete process.env.MAGPIE_GPTFREE_HOME;
    else process.env.MAGPIE_GPTFREE_HOME = originalHome;
  });
  await upsertPool(account);
  const id = IMAGE_MODEL_IDS[1];
  function freshCatalog() {
    const host = spawnSync(process.execPath, ["--input-type=module", "-e", `
      import assert from 'node:assert/strict';
      import { GPTFreePoolPlugin } from ${JSON.stringify(new URL("../index.mjs", import.meta.url).href)};
      let calls = [];
      globalThis.fetch = async url => { calls.push(String(url)); return new Response(null, {status: 403}); };
      const { provider } = await GPTFreePoolPlugin();
      const models = await provider.models({}, {auth: {type: 'api', metadata: {poolSlot: '${accountSlotTag(email)}'}}});
      assert.equal(calls.length, 1);
      assert.equal(new URL(calls[0]).pathname, '/backend-api/codex/models');
      console.log(JSON.stringify(models));
    `], { cwd: root, encoding: "utf8" });
    assert.equal(host.status, 0, host.stderr);
    return JSON.parse(host.stdout);
  }
  assert.deepEqual(freshCatalog(), {});
  await recordQuotaCheck({ email, quota: 5 });
  const statsFile = join(root, "pool-stats.json");
  const before = await readFile(statsFile, "utf8");
  const trials = freshCatalog();
  assert.deepEqual(Object.keys(trials), IMAGE_MODEL_IDS);
  for (const model of Object.values(trials)) {
    assert.match(model.name, /手动试用.*1–4 张.*可能消耗生图额度/);
    assert.equal(model.api.npm, "@ai-sdk/openai-compatible");
    assert.equal(model.capabilities.output.image, true);
  }
  assert.equal(await readFile(statsFile, "utf8"), before);
  const diag = catalogDiagnostics(account, await readPoolStats());
  assert.deepEqual(diag.webImage.trial, IMAGE_MODEL_IDS);
  assert.deepEqual(diag.webImage.verified, []);
  assert.deepEqual(diag.webText.verified, []);
  assert.deepEqual(await discoverPoolModels({ read, fetcher }), {});
  const generate = (n, runWorker) => poolFetch(`${CODEX_BASE}/images/generations`, {
    method: "POST", body: JSON.stringify({ model: id, prompt: "fixture", n }),
  }, { read, statsFile, runWorker });
  const result = await generate(2, async () => ({ ok: true, data: [{ b64_json: "YQ==" }] }));
  assert.equal((await result.json()).data.length, 2);
  const verified = freshCatalog();
  assert.doesNotMatch(verified[id].name, /试用/);
  assert.match(verified[IMAGE_MODEL_IDS[0]].name, /试用/);
  const disk = await readFile(statsFile, "utf8");
  assert.ok(!disk.includes(email) && !disk.includes(token));
  const changed = { ...account, accessToken: token + "v2", updatedAt: new Date(Date.now() + 1000).toISOString() };
  assert.deepEqual(catalogDiagnostics(changed, await readPoolStats()).webImage.verified, []);
  assert.deepEqual(catalogDiagnostics(changed, await readPoolStats()).webImage.trial, []);
  await generate(1, async () => ({ ok: false, http_status: 403, error_code: "forbidden" }));
  assert.deepEqual(freshCatalog(), {});
  forgetCapabilities(email);
  assert.equal(catalogDiagnostics(account, await readPoolStats(), Date.now() + 86400000).webImage.status, "rejected");
});

test("legacy successful calls support trials only, constrained by slot and ordinary availability", async () => {
  const target = { statsStore: createInMemoryStatsStore() };
  const discover = extra => discoverPoolModels({ read, fetcher, ...target, ...extra });
  await recordQuotaCheck({ email, quota: null }, target);
  assert.deepEqual(await discover(), {});
  await recordImageCall({ email, success: true }, target);
  assert.match((await discover())[IMAGE_MODEL_IDS[0]].name, /试用/);
  assert.deepEqual(await discover({ preferredSlot: accountSlotTag("other@example.invalid") }), {});
  await recordQuotaCheck({ email, quota: 0 }, target);
  assert.deepEqual(await discover(), {});
  await recordQuotaCheck({ email, quota: 3 }, target);
  await recordQuotaCheck({ email, error: "fixture", httpStatus: 403 }, target);
  const afterCooldown = Date.now() + 86400000;
  const rejected = catalogDiagnostics(account, await readPoolStats(target), afterCooldown);
  assert.equal(rejected.webImage.status, "rejected");
  assert.deepEqual(rejected.webImage.trial, []);
  await recordQuotaCheck({ email, quota: 3 }, target);
  await recordQuotaCheck({ email, error: "fixture", httpStatus: 401 }, target);
  assert.deepEqual(await discover(), {});
});
