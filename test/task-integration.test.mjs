import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CODEX_BASE, poolFetch } from '../lib/codex-pool.mjs';
import { createInMemoryStatsStore, recordQuotaCheck } from '../lib/pool-stats.mjs';
import { createTaskStore } from '../lib/task-store.mjs';
import { createPythonWorkerPool, runWebImageWorkerSpawn } from '../lib/chatgpt-web-image.mjs';
import { observeChatResponse } from '../lib/task-response.mjs';

const bytes = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aRZkAAAAASUVORK5CYII=', 'base64');
const receipt = '845a2bdb-e52e-41d4-9a77-b931ac517efe';
function owner() {
  const email = 'owner@example.invalid';
  const payload = { exp: Math.floor(Date.now() / 1000) + 3600, email };
  return { email, accessToken: `e30.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.fixture` };
}

test('public image entry writes ordered files, diagnostics and recovery handles with no duplicate submissions', async () => {
  const root = await mkdtemp(join(tmpdir(), 'gptfree-delivery-'));
  const taskStore = createTaskStore({ root });
  const acc = owner();
  const statsStore = createInMemoryStatsStore();
  try {
    await recordQuotaCheck({ email: acc.email, quota: 6, hasImageLimit: true }, { statsStore });
    const calls = [];
    const response = await poolFetch(`${CODEX_BASE}/images/generations`, {
      method: 'POST', body: JSON.stringify({ prompt: 'private fixture prompt', n: 3, model: 'gpt-image-2' }),
    }, { read: async () => [acc], statsStore, taskStore,
      runWorker: async (_payload, { itemIndex, onProgress }) => {
        calls.push(itemIndex);
        onProgress({ phase: 'started' });
        onProgress({ phase: 'submitting' });
        if (itemIndex === 2) {
          onProgress({ phase: 'receipt', receipt });
          return { ok: false, http_status: 504, error_code: 'worker_timeout', submission: 'possibly_submitted' };
        }
        return { ok: true, data: [{ b64_json: bytes.toString('base64'), media_type: 'image/png',
          inspection: { actualFormat: 'png', width: 1, height: 1, frameCount: 1, hasTransparentPixels: false, warnings: [] } }] };
      },
    });
    assert.equal(response.status, 200);
    assert.equal((await response.json()).data.length, 2);
    const [task] = await taskStore.list();
    assert.equal(task.items[2].code, 'result_unknown');
    assert.equal(task.items[2].reason, '可能已提交，结果待确认');
    assert.equal(task.status, 'partial');
    assert.equal(task.completed, 2);
    assert.deepEqual(task.items.map(i => i.state), ['success', 'success', 'unknown']);
    assert.equal(task.items[0].inspection.width, 1);
    const nextProcess = createTaskStore({ root });
    assert.deepEqual((await nextProcess.file(task.id, 0)).bytes, bytes);
    assert.deepEqual(await nextProcess.act(task.id, 2, 'recover', { revision: task.revision }), { url: `https://chatgpt.com/c/${receipt}` });
    assert.equal(JSON.stringify(await nextProcess.detail(task.id)).includes(receipt), false);
    assert.equal(JSON.stringify(task).includes('private fixture prompt'), false);
    assert.deepEqual(calls.sort(), [0, 1, 2]);
    nextProcess.close();
  } finally { taskStore.close(); await rm(root, { recursive: true, force: true }); }
});

test('chat accounting reads on demand, ignores protocol headers, and forwards cancel exactly once', async () => {
  let upstreamPulls = 0, upstreamCancels = 0;
  const events = [];
  const enc = new TextEncoder();
  const response = new Response(new ReadableStream({
    pull(c) {
      upstreamPulls++;
      const event = upstreamPulls === 1 ? { type: 'response.created' } : { type: 'response.output_text.delta', delta: '你' };
      c.enqueue(enc.encode(`data: ${JSON.stringify(event)}\n\n`));
    }, cancel() { upstreamCancels++; },
  }, { highWaterMark: 0 }), { headers: { 'content-type': 'text/event-stream' } });
  const observed = observeChatResponse(response, {
    markFirstChunk: async () => events.push('first'), finish: async (_id, outcome) => events.push(outcome.status),
  }, 'fixture');
  assert.equal(upstreamPulls, 0);
  const reader = observed.body.getReader();
  await reader.read();
  assert.deepEqual(events, []);
  await reader.read();
  await reader.cancel();
  assert.deepEqual(events, ['first', 'cancelled']);
  assert.equal(upstreamPulls, 2);
  assert.equal(upstreamCancels, 1);
});

test('spawned and reusable workers parse fragmented progress and a coalesced terminal frame', async () => {
  const root = await mkdtemp(join(tmpdir(), 'gptfree-frames-'));
  const workerPath = join(root, 'fixture.py');
  const python = async () => 'python3';
  await writeFile(workerPath, `import sys,json\nfor line in sys.stdin:\n req=json.loads(line)\n print('{"type":"progress","phase":"submitting"}',flush=True)\n sys.stdout.write('{"type":"progress","phase":"receipt","receipt":"${receipt}"}\\n'+json.dumps({'ok':True,'id':req['id']})+'\\n');sys.stdout.flush()\n if '--serve-stdio' not in sys.argv:break\n`);
  const pool = createPythonWorkerPool({ python, workerPath, maxWorkers: 1 });
  try {
    for (const method of [(p,o) => runWebImageWorkerSpawn(p, { ...o, python, workerPath }), pool.run, pool.run]) {
      const events = [];
      const output = await method({ id: 42 }, { onProgress: (e) => events.push(e) });
      assert.equal(output.id, 42);
      assert.deepEqual(events.map(e => e.phase), ['started', 'submitting', 'receipt']);
      assert.equal(events.at(-1).receipt, receipt);
    }
  } finally { pool.destroyAll(); await rm(root, { recursive: true, force: true }); }
});
