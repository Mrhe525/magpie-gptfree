import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile, mkdir, readdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fork } from 'node:child_process';
import { once } from 'node:events';
import { createTaskStore, setTaskExecutor } from '../lib/task-store.mjs';
import { CODEX_BASE, poolFetch } from '../lib/codex-pool.mjs';

const image = { b64_json: Buffer.from('private pixels').toString('base64'), media_type: 'image/png' };
async function fixture(t, options = {}) {
  const root = await mkdtemp(resolve('.task-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const store = createTaskStore({ root, ...options });
  t.after(() => store.close());
  const id = await store.start({ kind: 'image', requested: 3, input: { prompt: 'private prompt', images: [], masks: [] } });
  return { root, store, id };
}

test('batch delivery, encrypted artifacts, repeated finish and cleanup during download', async t => {
  let now = 100;
  const { root, store, id } = await fixture(t, { clock: () => now });
  await Promise.all([0, 1].map(i => store.updateItem(id, i, { state: 'success', image })));
  await store.updateItem(id, 2, { state: 'unknown', slot: 'private slot', receipt: 'ad9df263-49cc-44a2-ad0b-c5250b72e533' });
  await assert.rejects(store.file(id, 0));
  await store.finish(id);
  const task = await store.detail(id);
  await store.finish(id);
  assert.equal((await store.detail(id)).revision, task.revision);
  assert.equal(task.status, 'partial'); assert.equal(task.completed, 2);
  const bytes = (await store.file(id, 0)).bytes;
  for (const name of await readdir(join(root, 'tasks', id))) {
    assert.equal((await readFile(join(root, 'tasks', id, name))).includes('private'), false);
  }
  assert.doesNotMatch(JSON.stringify(task), /private/);
  now += 86400001;
  await store.prune(); assert.equal((await store.detail(id)).items[0].storage, 'cleaned');
  assert.equal(bytes.toString(), 'private pixels');
  now += 7 * 86400000; await store.prune(); assert.deepEqual(await store.list(), []);
});

test('idle maintenance expires ciphertext and metadata without another task request', async t => {
  let now = 100;
  const { root, store, id } = await fixture(t, { clock: () => now, maintenanceMs: 20 });
  await store.updateItem(id, 0, { state: 'success', image }); await store.finish(id);
  const dir = join(root, 'tasks', id);
  async function waitFor(check) {
    const end = Date.now() + 3000;
    while (!await check()) {
      assert.ok(Date.now() < end, 'idle maintenance deadline');
      await new Promise(resolve => setTimeout(resolve, 20));
    }
  }
  try {
    now += 86400001;
    await waitFor(async () => !(await readdir(dir)).some(name => name.endsWith('.enc')));
    now += 6 * 86400000;
    await waitFor(async () => !(await readdir(join(root, 'tasks'))).includes(id));
  } finally { await store.close(); }
});

test('local staging failure preserves success and blocked finish denies every file', async t => {
  const { root, id, store } = await fixture(t);
  const attempt = (await store.detail(id)).items[0].attemptId;
  await mkdir(join(root, 'tasks', id, attempt + '.enc'));
  await store.updateItem(id, 0, { state: 'success', image });
  assert.equal((await store.detail(id)).items[0].storage, 'write_failed');
  await store.updateItem(id, 1, { state: 'success', image: { ...image, inspection: { width: 42, actualFormat: 'GIF' } } });
  await store.finish(id, { status: 'blocked' }); await store.finish(id);
  assert.equal((await store.detail(id)).items[1].inspection, undefined);
  await assert.rejects(store.file(id, 1));
  assert.equal((await store.detail(id)).completed, 0);
});

test('dead producer reconciles encrypted orphan and never resubmits ambiguous intent', async t => {
  const { root, store } = await fixture(t);
  const child = fork(new URL('./fixtures/task-process.mjs', import.meta.url), [root, 'produce'], { stdio: ['ignore','ignore','inherit','ipc'] });
  const exit = once(child, 'exit'); const [id] = await once(child, 'message'); await exit;
  const task = await store.detail(id);
  assert.equal(task.items[0].storage, 'stored'); assert.equal(task.items[1].state, 'unknown');
  await assert.rejects(store.file(id, 0));
  await assert.rejects(store.act(id, 1, 'retry', { revision: task.revision }));
});

test('two hosts coalesce one explicit retry, pinned to the original slot', async t => {
  const { root, store, id } = await fixture(t);
  const revision = await eligible(store, id);
  let calls = 0, release, entered;
  const gate = new Promise(resolve => { release = resolve; });
  const ready = new Promise(resolve => { entered = resolve; });
  setTaskExecutor(async job => {
    entered(); calls++;
    assert.equal(job.action, 'retry'); assert.equal(job.slot, 'slot'); assert.equal(job.input.n, 1);
    assert.equal(job.input.prompt, 'private prompt'); assert.ok(job.signal instanceof AbortSignal);
    await job.onProgress({ queueMs: 5 }); await gate; return { image };
  });
  t.after(() => { release(); setTaskExecutor(null); });
  const attempt = store.act(id, 0, 'retry', { revision }); await ready;
  const child = fork(new URL('./fixtures/task-process.mjs', import.meta.url), [root, 'duplicate', id, String(revision)], { stdio: ['ignore','ignore','inherit','ipc'] });
  const exit = once(child, 'exit'); const [duplicate] = await once(child, 'message'); await exit;
  await assert.rejects(store.act(id, 0, 'recover', { revision }));
  release(); assert.deepEqual(await attempt, duplicate); assert.equal(calls, 1);
  assert.equal((await store.detail(id)).items[0].queueMs, 5);
  assert.equal((await store.file(id, 0)).bytes.toString(), 'private pixels');
  await assert.rejects(store.act(id, 0, 'retry', { revision }));
});

async function eligible(store, id) {
  await store.updateItem(id, 0, { state: 'failed', slot: 'slot', code: 'local_pre_submit_failure' });
  await store.finish(id); return (await store.detail(id)).revision;
}

test('recovery uses only the stored official UUID or local file', async t => {
  const { store, id, root } = await fixture(t);
  const receipt = 'ad9df263-49cc-44a2-ad0b-c5250b72e533';
  await assert.rejects(store.updateItem(id, 1, { state: 'unknown', receipt: 'https://example.com/' }));
  await store.updateItem(id, 0, { state: 'success', image });
  await store.updateItem(id, 1, { state: 'unknown', receipt, slot: 'private slot' });
  await store.finish(id);
  const second = createTaskStore({ root }); t.after(() => second.close());
  const { revision } = await second.detail(id);
  assert.deepEqual(await second.act(id, 0, 'recover', { revision }), { file: true });
  assert.deepEqual(await second.act(id, 1, 'recover', { revision }), { url: `https://chatgpt.com/c/${receipt}` });
  assert.equal((await readFile(join(root, 'tasks', id, 'manifest.json'))).includes(receipt), false);
  await assert.rejects(second.act(id, 1, 'retry', { revision }));
  await assert.rejects(second.act(id, 2, 'recover', { revision }));
});

test('expired inputs require exact item-scoped restoration', async t => {
  let now = 1; const { store, id } = await fixture(t, { clock: () => now });
  setTaskExecutor(async () => ({ image })); t.after(() => setTaskExecutor(null));
  let revision = await eligible(store, id);
  now += 1800001; assert.equal((await store.detail(id)).items[0].needsInput, true);
  await assert.rejects(store.act(id, 0, 'retry', { revision }));
  await assert.rejects(store.replaceInput(id, 0, revision, { prompt: 'changed' }));
  ({ revision } = await store.replaceInput(id, 0, revision, { prompt: 'private prompt', images: [], masks: [] }));
  await store.act(id, 0, 'retry', { revision }); assert.equal((await store.detail(id)).completed, 1);
});

test('concurrent producers preserve both revisions, chat records first chunk and cancellation', async t => {
  const { root, store, id } = await fixture(t);
  const child = fork(new URL('./fixtures/task-process.mjs', import.meta.url), [root, 'write', id], { stdio: ['ignore','ignore','inherit','ipc'] });
  const exit = once(child, 'exit'); await once(child, 'message'); child.send('start');
  await store.updateItem(id, 0, { state: 'failed' }); await exit;
  assert.deepEqual((await store.detail(id)).items.map(i => i.state), ['failed', 'success', 'queued']);
  const chat = await store.start({ kind: 'chat' });
  assert.equal(await store.markFirstChunk(chat), await store.markFirstChunk(chat));
  await store.finish(chat, { status: 'cancelled' }); assert.equal((await store.detail(chat)).status, 'cancelled');
});

test('restricted failures and corruption never dispatch an executor', async t => {
  const { store, root } = await fixture(t);
  let calls = 0; setTaskExecutor(() => { calls++; }); t.after(() => setTaskExecutor(null));
  for (const code of ['rate_limited', 'unauthorized', 'challenge', 'unknown', 'private upstream text', 'policy_blocked']) {
    const id = await store.start({ kind: 'image', input: { prompt: 'example' } });
    await store.updateItem(id, 0, { state: 'failed', slot: 'slot', code }); await store.finish(id);
    const task = await store.detail(id); assert.doesNotMatch(JSON.stringify(task), /upstream text/);
    await assert.rejects(store.act(id, 0, 'retry', { revision: task.revision }));
  }
  const id = await store.start({ kind: 'image' }); await store.updateItem(id, 0, { state: 'success', image }); await store.finish(id);
  await writeFile(join(root, 'tasks', id, (await store.detail(id)).items[0].attemptId + '.enc'), 'bad');
  await assert.rejects(store.file(id, 0)); assert.equal((await store.detail(id)).items[0].storage, 'unreadable'); assert.equal(calls, 0);
});

test('prune caps completed task directories at maxTasks while keeping active tasks', async t => {
  let now = 1000;
  const { root, store, id: activeId } = await fixture(t, { clock: () => now, maxTasks: 3 });
  const finishedIds = [];
  for (let i = 0; i < 5; i++) {
    now += 1000;
    const tid = await store.start({ kind: 'chat' });
    await store.finish(tid, { status: 'complete' });
    finishedIds.push(tid);
  }
  await store.prune();
  const remaining = (await readdir(join(root, 'tasks'))).filter(n => /^[0-9a-f-]{36}$/.test(n));
  assert.ok(remaining.includes(activeId), 'running task must not be evicted');
  assert.ok(!remaining.includes(finishedIds[0]), 'oldest finished task should be evicted');
  assert.ok(!remaining.includes(finishedIds[1]), 'second oldest finished task should be evicted');
  assert.ok(!remaining.includes(finishedIds[2]), 'third oldest finished task should be evicted to stay within maxTasks');
  assert.ok(remaining.includes(finishedIds[3]));
  assert.ok(remaining.includes(finishedIds[4]));
  assert.equal(remaining.length, 3);
  assert.equal((await store.list()).length, 3);
});

test('image multi-account failover with active taskStore transitions slot cleanly without 507', async t => {
  const root = await mkdtemp(resolve('.task-failover-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const store = createTaskStore({ root });
  t.after(() => store.close());
  const makeJwt = (email) => [
    Buffer.from('{"alg":"RS256"}').toString('base64url'),
    Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 3600, email })).toString('base64url'),
    'sig',
  ].join('.');
  const accounts = [
    { email: 'failover-a@example.com', accessToken: makeJwt('failover-a@example.com') },
    { email: 'failover-b@example.com', accessToken: makeJwt('failover-b@example.com') },
  ];
  const seen = [];
  const res = await poolFetch(`${CODEX_BASE}/images/generations`, {
    method: 'POST',
    body: JSON.stringify({ model: 'gpt-image-2.6', prompt: 'a red apple', n: 1 }),
  }, {
    read: async () => accounts,
    taskStore: store,
    runWorker: async (payload) => {
      seen.push(payload.access_token);
      if (seen.length === 1) {
        return { ok: false, http_status: 429, error_code: 'image_quota_exhausted', retry_after: 60 };
      }
      return {
        ok: true,
        created: Math.floor(Date.now() / 1000),
        data: [{ b64_json: image.b64_json, media_type: 'image/png' }],
      };
    },
  });
  assert.equal(res.status, 200);
  assert.equal(seen.length, 2);
  const body = await res.json();
  assert.equal(body.data?.[0]?.b64_json, image.b64_json);
  const listed = await store.list();
  assert.equal(listed.length, 1);
  assert.equal(listed[0].status, 'complete');
  assert.equal(listed[0].items[0].previousAttempts.length, 1);
});
