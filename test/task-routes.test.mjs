import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { mkdtemp, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createGuiService } from '../lib/gui-service.mjs';
import { createTaskStore, setTaskExecutor } from '../lib/task-store.mjs';

async function fixture(t) {
  let now = 10;
  const root = await mkdtemp(resolve('.task-routes-'));
  const store = createTaskStore({ root, clock: () => now });
  t.after(async () => { setTaskExecutor(null); store.close(); await rm(root, { recursive: true }); });
  const service = createGuiService({ taskStore: store, poolRead: async () => { throw Error('unexpected account lookup'); }, sessionFile: false });
  // Invoke the normal HTTP listener without binding or connecting a socket.
  service.server.address = () => ({ port: 12345 });
  const handle = service.server.listeners('request')[0];
  const headers = { host: '127.0.0.1:12345', origin: 'null', 'content-type': 'application/json' };
  async function request(url, data, customHeaders) {
    const req = Readable.from(data === undefined ? [] : [Buffer.from(JSON.stringify(data))]);
    Object.assign(req, { url, headers: { ...headers, ...customHeaders }, method: data === undefined ? 'GET' : 'POST' });
    const res = { setHeader() {}, writeHead(status, h) { this.status = status; this.headers = h; }, end(body) { this.body = body; } };
    await handle(req, res); return res;
  }
  await request('/ui'); headers['x-gptfree-session'] = [...service.sessions.keys()][0];
  return { store, request, expire: () => { now += 1800001; } };
}

test('task GUI routes enforce host, origin, session, item scope, revision and actual body bytes', async t => {
  const { store, request, expire } = await fixture(t);
  const id = await store.start({ kind: 'image', input: { prompt: 'secret test prompt', images: [], masks: [] } });
  await store.updateItem(id, 0, { state: 'failed', code: 'local_pre_submit_failure', slot: 'private slot' });
  await store.finish(id);
  const item = `/api/tasks/${id}/items/0`;
  assert.equal((await request('/api/tasks', undefined, { host: 'example.invalid' })).status, 403);
  assert.equal((await request('/api/tasks', undefined, { 'x-gptfree-session': '' })).status, 403);
  assert.equal((await request(item + '/retry', {}, { origin: 'https://example.invalid' })).status, 403);
  assert.equal((await request(item + '/retry', {}, { 'content-type': 'text/plain' })).status, 403);
  assert.equal((await request(item + '/retry', { filler: 'a'.repeat(1025) })).status, 413);
  assert.equal((await request(`/api/tasks/${id}/items/100/file`)).status, 404);
  assert.equal((await request(item + '/file')).status, 409);
  const list = await request('/api/tasks'); assert.equal(list.status, 200); assert.doesNotMatch(list.body, /secret|private/);
  const diagnostic = await request(`/api/tasks/${id}/export`); assert.doesNotMatch(diagnostic.body, /secret|private|attemptId|receipt/);
  const { revision } = JSON.parse((await request(`/api/tasks/${id}`)).body);
  let calls = 0; setTaskExecutor(async () => { calls++; return { image: { b64_json: 'YQ==', media_type: 'image/png' } }; });
  expire();
  assert.equal((await request(item + '/retry', { revision })).status, 409);
  assert.equal((await request(item + '/inputs', { revision, input: { slot: 'another' } })).status, 400);
  const restored = await request(item + '/inputs', { revision, input: { prompt: 'secret test prompt', images: [], masks: [] } });
  assert.equal(restored.status, 200);
  assert.equal((await request(item + '/retry', { revision: JSON.parse(restored.body).revision })).status, 200);
  assert.equal(calls, 1);
  const file = await request(item + '/file'); assert.equal(file.body.toString(), 'a'); assert.equal(file.headers['Content-Type'], 'image/png');
  assert.match(file.headers['Content-Disposition'], /^attachment;/);
  const cleanup = `/api/tasks/${id}/cleanup`;
  const rev = (await store.detail(id)).revision;
  assert.equal((await request(item + '/file', undefined, { 'x-gptfree-session': '' })).status, 403);
  assert.equal((await request(cleanup, { revision: rev }, { 'x-gptfree-session': '' })).status, 403);
  assert.equal((await request(cleanup, { revision })).status, 409);
  assert.equal((await request(cleanup, { revision: rev })).status, 200);
  assert.equal((await request(item + '/file')).status, 409);
  assert.equal((await store.detail(id)).status, 'complete');
});

test('an image downloaded from the original conversation can be attached once without submitting again', async t => {
  const { store, request } = await fixture(t);
  const id = await store.start({ kind: 'image', requested: 2 });
  await store.updateItem(id, 0, { state: 'unknown', code: 'result_unknown', receipt: '845a2bdb-e52e-41d4-9a77-b931ac517efe' });
  await store.updateItem(id, 1, { state: 'unknown', code: 'result_unknown' });
  await store.finish(id);
  const { revision } = await store.detail(id);
  let generations = 0;
  setTaskExecutor(async () => { generations++; });
  const png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aRZkAAAAASUVORK5CYII=';
  const route = `/api/tasks/${id}/items`;
  const attach = (ordinal, b64, headers) => request(`${route}/${ordinal}/recovered-file`, { revision, b64 }, headers);
  assert.equal((await attach(0, png, { 'x-gptfree-session': '' })).status, 403);
  assert.equal((await attach(0, 'bm90IGFuIGltYWdl')).status, 400);
  assert.equal((await attach(1, png)).status, 409);
  const responses = await Promise.all([attach(0, png), attach(0, png)]);
  assert.deepEqual(responses.map(r => r.status).sort(), [200, 409]);
  const task = await store.detail(id);
  assert.equal(task.completed, 1);
  assert.equal(task.items[0].recovered, true);
  assert.equal(task.items[1].state, 'unknown');
  const file = await request(`${route}/0/file`);
  assert.equal(file.headers['Content-Type'], 'image/png');
  assert.deepEqual(file.body, Buffer.from(png, 'base64'));
  assert.equal(JSON.parse((await request('/api/tasks')).body).aggregate.recovered, 1);
  assert.equal(generations, 0);
});

test('reselected edit inputs restore pinned options, names and dimensions once', async t => {
  const { store, request, expire } = await fixture(t);
  const file = { filename: 'folder/private.png', mime_type: 'image/png', b64: 'YQ==', width: 1, height: 2 };
  const input = { prompt: 'private prompt', size: '50x60', n: 2, images: [file], masks: [{ ...file, b64: 'Yg==' }] };
  const id = await store.start({ kind: 'edit', requested: 2, input });
  await store.updateItem(id, 0, { state: 'failed', slot: 'private slot', code: 'local_pre_submit_failure' });
  const receipt = '845a2bdb-e52e-41d4-9a77-b931ac517efe';
  await store.updateItem(id, 1, { state: 'unknown', receipt, queueMs: 120, code: 'result_unknown' });
  await store.finish(id); expire();
  setTaskExecutor(async job => {
    assert.equal(job.input.n, 1); assert.equal(job.input.size, '50x60');
    assert.deepEqual(job.input.images, [{ ...file, filename: 'private.png' }]);
    assert.equal(job.input.masks[0].b64, 'Yg==');
    return { image: { b64_json: 'YQ==', media_type: 'image/png', inspection: { width: 1, actualFormat: 'PNG',
      filename: 'private.png', warnings: ['private prompt', '要求宽度 50，收到 1'] } } };
  });
  const { revision } = await store.detail(id);
  const route = `/api/tasks/${id}/items/0`;
  const selected = { prompt: ' private prompt ', images: [{ filename: 'private.png', b64: 'YQ==' }], masks: [{ filename: 'private.png', b64: 'Yg==' }] };
  const restore = input => request(route + '/inputs', { input, revision });
  assert.equal((await restore({ ...selected, masks: [] })).status, 409);
  assert.equal((await restore({ ...selected, images: [{ ...selected.images[0], filename: 'different.png' }] })).status, 409);
  assert.equal((await restore({ ...selected, images: Array(11).fill(selected.images[0]) })).status, 400);
  const restored = await restore(selected); assert.equal(restored.status, 200);
  assert.equal((await restore(selected)).body, restored.body);
  assert.equal((await request(route + '/retry', { revision: JSON.parse(restored.body).revision })).status, 200);
  const result = await request('/api/tasks');
  assert.doesNotMatch(result.body, /private|845a2bdb/);
  const { tasks: [task], aggregate } = JSON.parse(result.body);
  assert.deepEqual(task.items[0].inspection, { width: 1, actualFormat: 'PNG', warnings: ['要求宽度 50，收到 1'] });
  assert.deepEqual(aggregate, { windowDays: 7, samples: 1, cancelled: 0, complete: 0, completeRate: 0, images: 2, delivered: 1,
    imageDeliveryRate: 0.5, withReceipt: 1, withoutReceipt: 0, recovered: 0, queueSamples: 1, queueP95Ms: 120 });
  const chat = await store.start({ kind: 'chat' });
  await store.finish(chat, { status: 'complete' });
  const cancelled = await store.start({ kind: 'image', requested: 2 });
  await store.updateItem(cancelled, 0, { state: 'success', image: { b64_json: 'YQ==', media_type: 'image/png' } });
  await store.finish(cancelled, { status: 'cancelled' });
  const after = JSON.parse((await request('/api/tasks')).body).aggregate;
  assert.deepEqual(after, { ...aggregate, cancelled: 1 });
  assert.doesNotMatch((await request(`/api/tasks/${id}/export`)).body, /private|845a2bdb|inspection|warnings/);
});
