import { readFile } from 'node:fs/promises';
import { parseImageRequest } from './chatgpt-web-image.mjs';

const { version } = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
const MAX_INPUT_BYTES = 32 * 1024 ** 2;
const MAX_RECOVERED_BYTES = 16 * 1024 ** 2;
const MAX_RECOVERED_REQUEST = 4 * Math.ceil(MAX_RECOVERED_BYTES / 3) + 1024;
const MAX_FILE_CHARS = 4 * Math.ceil(10 * 1024 ** 2 / 3);
function reject(status) { throw Object.assign(new Error('Invalid task request'), { status }); }
async function body(req, limit) {
  if (Number(req.headers['content-length']) > limit) reject(413);
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) reject(413);
    chunks.push(chunk);
  }
  let data;
  try { data = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { reject(400); }
  if (!Number.isSafeInteger(data?.revision) || data.revision < 1) reject(400);
  return data;
}
function recoveredImage(b64) {
  if (typeof b64 !== 'string' || !b64 || b64.length > MAX_RECOVERED_REQUEST) reject(400);
  const bytes = Buffer.from(b64, 'base64');
  if (bytes.length > MAX_RECOVERED_BYTES || bytes.toString('base64') !== b64) reject(400);
  let mime;
  if (bytes.length >= 45 && bytes.readBigUInt64BE(0) === 0x89504e470d0a1a0an && bytes.toString('ascii', 12, 16) === 'IHDR' &&
      bytes.toString('ascii', bytes.length - 8, bytes.length - 4) === 'IEND') mime = 'png';
  else if (bytes.length >= 14 && /^GIF8[79]a$/.test(bytes.toString('ascii', 0, 6)) && bytes.at(-1) === 0x3b) mime = 'gif';
  else if (bytes.length >= 8 && bytes.readUInt16BE(0) === 0xffd8 && bytes.readUInt16BE(bytes.length - 2) === 0xffd9) mime = 'jpeg';
  else if (bytes.length >= 20 && bytes.toString('ascii', 0, 4) === 'RIFF' && bytes.toString('ascii', 8, 12) === 'WEBP' &&
      bytes.readUInt32LE(4) === bytes.length - 8) mime = 'webp';
  if (!mime) reject(400);
  return { b64_json: b64, media_type: `image/${mime}` };
}
function json(res, value) {
  res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(value));
}
function diagnostics(task) {
  return { id: task.id, version, elapsedMs: task.elapsedMs, code: task.code,
    items: task.items.map(({ index, state, code, queueMs, upstreamMs, downloadMs }) => ({ index, state, code, queueMs, upstreamMs, downloadMs })) };
}

function aggregate(tasks) {
  const imageTasks = tasks.filter(t => t.kind !== 'chat' && t.ended != null && t.status !== 'running');
  const cancelled = imageTasks.filter(t => t.cancelled || t.status === 'cancelled').length;
  const ended = imageTasks.filter(t => !t.cancelled && t.status !== 'cancelled');
  let complete = 0, images = 0, delivered = 0, withReceipt = 0, withoutReceipt = 0, recovered = 0;
  const queue = [];
  for (const task of ended) {
    if (task.status === 'complete') complete++;
    images += task.requested; delivered += task.completed;
    for (const item of task.items) {
      if (item.state === 'unknown') {
        if (item.hasReceipt) withReceipt++; else withoutReceipt++;
      }
      if (item.recovered) recovered++;
      if (item.queueMs != null) queue.push(item.queueMs);
    }
  }
  queue.sort((a, b) => a - b);
  return { windowDays: 7, samples: ended.length, cancelled, complete, completeRate: ended.length ? complete / ended.length : null,
    images, delivered, imageDeliveryRate: images ? delivered / images : null, withReceipt, withoutReceipt, recovered,
    queueSamples: queue.length, queueP95Ms: queue[Math.ceil(queue.length * 0.95) - 1] ?? null };
}

// Call only after the enclosing GUI's Host, Origin, session and JSON checks.
export async function serveTaskRoute(req, res, path, store) {
  if (req.method === 'GET' && path === '/api/tasks') { const tasks = await store.list(); json(res, { tasks, aggregate: aggregate(tasks) }); return; }
  const match = /^\/api\/tasks\/([a-f0-9-]{36})(?:\/(export|cleanup)|\/items\/(0|[1-9]\d?)\/(file|recover|retry|inputs|recovered-file))?$/.exec(path);
  if (!match) reject(404);
  const [, id, diagnostic, ordinal, action] = match;
  const index = Number(ordinal);
  if (diagnostic === 'cleanup') {
    if (req.method !== 'POST') reject(405);
    const data = await body(req, 1024);
    if (Object.keys(data).length !== 1) reject(400);
    json(res, await store.cleanup(id, data.revision)); return;
  }
  if (!action && req.method === 'GET') {
    const task = await store.detail(id);
    json(res, diagnostic ? diagnostics(task) : task); return;
  }
  if (action === 'file' && req.method === 'GET') {
    const { media_type, bytes } = await store.file(id, index);
    res.writeHead(200, { 'Content-Type': media_type, 'Content-Length': bytes.length,
      'Content-Disposition': `attachment; filename="${id}-${index + 1}.${media_type.slice(6)}"` });
    res.end(bytes); return;
  }
  if (action === 'recovered-file' && req.method === 'POST') {
    const data = await body(req, MAX_RECOVERED_REQUEST);
    if (Object.keys(data).length !== 2) reject(400);
    json(res, await store.attachRecovered(id, index, data.revision, recoveredImage(data.b64)));
    return;
  }
  if (req.method !== 'POST' || !['recover', 'retry', 'inputs'].includes(action)) reject(405);
  const data = await body(req, action === 'inputs' ? MAX_INPUT_BYTES : 1024);
  if (action !== 'inputs') {
    if (Object.keys(data).length !== 1) reject(400);
    json(res, await store.act(id, index, action, data)); return;
  }
  if (Object.keys(data).length !== 2 || !data.input || typeof data.input !== 'object') reject(400);
  const task = await store.detail(id);
  if (!task.items[index]) reject(404);
  const input = data.input;
  const allowed = ['prompt', 'model', 'images', 'masks', 'n', 'size', 'quality', 'background', 'output_format', 'frame_count', 'frame_duration_ms'];
  if (Object.keys(input).some(k => !allowed.includes(k)) || typeof input.prompt !== 'string' || input.prompt.length > 65536) reject(400);
  for (const files of [input.images ?? [], input.masks ?? []]) {
    if (!Array.isArray(files) || files.length > 8) reject(400);
    for (const f of files) {
      if (!f || typeof f.b64 !== 'string' || !f.b64 || f.b64.length % 4 || f.b64.length > MAX_FILE_CHARS) reject(400);
      if (f.filename !== undefined && (typeof f.filename !== 'string' || f.filename.length > 1024)) reject(400);
      if (f.mime_type !== undefined && (typeof f.mime_type !== 'string' || f.mime_type.length > 128)) reject(400);
      if (Buffer.from(f.b64, 'base64').toString('base64') !== f.b64) reject(400);
    }
  }
  const asUploads = files => files?.map(f => ({ b64_json: f.b64, filename: f.filename, mime_type: f.mime_type }));
  const edit = task.kind === 'edit';
  if (!edit && (input.images?.length || input.masks?.length)) reject(400);
  let parsed;
  try { parsed = await parseImageRequest(edit ? '/images/edits' : '/images/generations', { ...input, images: asUploads(input.images), masks: asUploads(input.masks) }, {}); }
  catch { reject(400); }
  const normalized = Object.fromEntries(Object.keys(input).map(k => [k, parsed[k]]));
  json(res, await store.replaceInput(id, index, data.revision, normalized, parsed));
}
