import { createHash, createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { link, mkdir, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { alive, processOwner, withTaskLock } from './task-lock.mjs';

const DAY = 86400000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TYPES = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'];
const STATES = ['queued', 'running', 'success', 'failed', 'unknown', 'cancelled'];
const RETRY = 'local_pre_submit_failure';
const POLICY = ['policy_blocked', 'content_policy_violation', 'blocked'];
const REASONS = {
  local_pre_submit_failure: '提交前本地失败', rate_limited: '请求受限', unauthorized: '授权失效',
  authorization_required: '需要重新授权', challenge: '需要验证', image_quota_exhausted: '生图额度已用尽',
  pool_empty: '没有可用账号', image_unavailable: '当前无法出图', result_unknown: '可能已提交，结果待确认',
  invalid_image: '输入图片无效', invalid_request: '请求参数无效', model_not_found: '模型不可用',
  worker_timeout: '工作进程超时', worker_start_failed: '工作进程启动失败', worker_crashed: '工作进程中断',
  invalid_worker_output: '工作进程返回异常', dependencies_missing: '缺少本地依赖', upstream_error: '上游服务异常',
  task_storage_unavailable: '本地任务记录写入失败', request_failed: '请求失败', stream_failed: '响应流中断',
  output_too_large: '工作进程输出过大', unsupported_capability: '不支持此功能', cancelled: '已取消', unknown: '原因未知', interrupted: '本地进程中断',
  policy_blocked: '内容政策拒绝', content_policy_violation: '内容政策拒绝', blocked: '内容政策拒绝',
};
const httpCode = value => typeof value === 'string' && /^http_[45]\d{2}$/.test(value);
const reason = code => httpCode(code) ? `请求失败（HTTP ${code.slice(5)}）` : REASONS[code];
const warningPattern = /^(?:GIF 帧数未验证|动画 PNG 帧数及透明像素未验证|未能完整校验图片|透明背景未验证|要求透明背景，未发现透明像素|要求 GIF 动画，收到(?:单帧 )?(?:GIF|PNG|JPEG|WEBP)|要求 (?:GIF|PNG|JPEG|WEBP)，收到 (?:GIF|PNG|JPEG|WEBP)|要求(?:宽度|高度) \d{1,10}，收到 \d{1,10}|要求 \d{1,10} 帧，收到 \d{1,10} 帧)$/u;
function inspection(raw) {
  if (!raw || typeof raw !== 'object') return undefined;
  const result = { warnings: [] };
  if (typeof raw.actualFormat === 'string' && /^(png|jpeg|webp|gif)$/i.test(raw.actualFormat)) result.actualFormat = raw.actualFormat;
  for (const key of ['width', 'height', 'frameCount']) {
    if (Number.isSafeInteger(raw[key]) && raw[key] > 0 && raw[key] <= 0xffffffff) result[key] = raw[key];
  }
  if (typeof raw.hasTransparentPixels === 'boolean') result.hasTransparentPixels = raw.hasTransparentPixels;
  if (Array.isArray(raw.warnings)) result.warnings = raw.warnings.slice(0, 8).filter(w => typeof w === 'string' && w.length <= 80 && warningPattern.test(w));
  return result;
}
const options = ['model', 'n', 'size', 'quality', 'background', 'output_format', 'frame_count', 'frame_duration_ms'];
function normalizeInput(input) {
  const result = structuredClone(input);
  if (typeof result.prompt === 'string') result.prompt = result.prompt.trim();
  for (const field of ['images', 'masks']) for (const file of result[field] ?? []) {
    if (typeof file.filename === 'string') {
      const name = file.filename.split(/[\\/]/).pop().replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 255);
      file.filename = !name || /^\.+$/.test(name) ? 'image.png' : name;
    }
  }
  return result;
}
function inputSettings(input) {
  const settings = Object.fromEntries(options.filter(k => input[k] !== undefined).map(k => [k, input[k]]));
  for (const field of ['images', 'masks']) {
    if (input[field]) settings[field] = input[field].map(f => Object.fromEntries(['mime_type', 'width', 'height'].filter(k => f[k] !== undefined).map(k => [k, f[k]])));
  }
  return settings;
}
function inputDigest(input) {
  const json = JSON.stringify(input, (_, value) => value && typeof value === 'object' && !Array.isArray(value)
    ? Object.fromEntries(Object.keys(value).sort().map(k => [k, value[k]])) : value);
  return createHash('sha256').update(json).digest('hex');
}
const codeOf = value => typeof value === 'string' && (Object.hasOwn(REASONS, value) || httpCode(value)) ? value : 'unknown';
let executor = null;
let singleton;
export function setTaskExecutor(fn) {
  if (fn !== null && typeof fn !== 'function') throw new TypeError('Invalid retry executor');
  executor = fn;
}
export function getTaskStore() { return singleton ??= createTaskStore(); }
function fail(status = 409) { throw Object.assign(new Error('Task action unavailable'), { status }); }
function itemAt(m, i) {
  if (!Number.isInteger(i) || i < 0 || i >= m.items.length) fail(404);
  return m.items[i];
}
async function atomic(path, bytes) {
  const temp = `${path}.${randomUUID()}.tmp`;
  try {
    await writeFile(temp, bytes, { mode: 0o600, flag: 'wx', flush: true });
    await rename(temp, path);
  } finally { await rm(temp, { force: true }); }
}
function summary(m) {
  if (m.blocked) return 'blocked';
  if (m.ended == null || m.items.some(i => i.retryOwner)) return 'running';
  const states = m.items.map(i => i.state);
  if (states.every(s => s === 'success')) return 'complete';
  if (states.includes('success')) return 'partial';
  if (states.includes('unknown')) return 'unknown';
  return states.every(s => s === 'cancelled') ? 'cancelled' : 'failed';
}

function resolveDefaultMaxTasks() {
  const raw = Number(process.env.MAGPIE_GPTFREE_MAX_TASKS || 300);
  if (!Number.isFinite(raw) || raw < 10) return 300;
  return Math.min(5000, Math.trunc(raw));
}

export function createTaskStore({ root = process.env.MAGPIE_GPTFREE_HOME || join(homedir(), '.magpie-gptfree'), clock = Date.now, quotaBytes = 256 * 1024 ** 2, maxTasks = resolveDefaultMaxTasks(), maintenanceMs = 60000 } = {}) {
  const base = join(root, 'tasks');
  const locks = join(base, '.locks');
  const inputs = new Map();
  const replacements = new Map();
  function forgetReplacement(k) { clearTimeout(replacements.get(k)?.timer); replacements.delete(k); }
  function inputFor(m, index) {
    const k = `${m.id}/${index}`;
    if (replacements.get(k)?.until <= clock()) forgetReplacement(k);
    return inputs.get(m.id)?.input ?? replacements.get(k)?.input;
  }
  let keyPromise;
  async function loadKey() {
    await mkdir(base, { recursive: true, mode: 0o700 });
    await mkdir(locks, { recursive: true, mode: 0o700 });
    const path = join(base, '.archive-key');
    try { return await readFile(path); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    const tmp = `${path}.${randomUUID()}`;
    try {
      await writeFile(tmp, randomBytes(32), { mode: 0o600, flag: 'wx', flush: true });
      try { await link(tmp, path); } catch (error) { if (error.code !== 'EEXIST') throw error; }
      return await readFile(path);
    } finally { await rm(tmp, { force: true }); }
  }
  function key() { return keyPromise ??= loadKey().catch(error => { keyPromise = null; throw error; }); }
  async function seal(label, data) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', await key(), iv);
    cipher.setAAD(Buffer.from(label));
    const body = Buffer.concat([cipher.update(data), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), body]);
  }
  async function open(label, path) {
    const bytes = await readFile(path);
    const cipher = createDecipheriv('aes-256-gcm', await key(), bytes.subarray(0, 12));
    cipher.setAAD(Buffer.from(label));
    cipher.setAuthTag(bytes.subarray(12, 28));
    return Buffer.concat([cipher.update(bytes.subarray(28)), cipher.final()]);
  }
  const manifest = id => join(base, id, 'manifest.json');
  const artifact = (m, i) => join(base, m.id, i.attemptId + '.enc');
  const label = (m, i) => `${m.id}/${i.attemptId}`;
  async function save(m) {
    m.revision++;
    await atomic(manifest(m.id), await seal(m.id, JSON.stringify(m)));
  }
  function forget(id) { clearTimeout(inputs.get(id)?.timer); inputs.delete(id); }
  function expireInput(m) {
    const entry = inputs.get(m.id);
    if (!entry || m.ended == null) return;
    const left = m.ended + DAY / 48 - clock();
    if (left <= 0 || m.blocked) forget(m.id);
    else if (!entry.timer) entry.timer = setTimeout(() => forget(m.id), left).unref();
  }
  async function imageFile(m, i) {
    const data = await open(label(m, i), artifact(m, i));
    const media_type = TYPES[data[0]];
    if (!media_type || data.length < 2) fail();
    return { media_type, bytes: data.subarray(1) };
  }
  async function purge(m) {
    for (const name of await readdir(join(base, m.id))) {
      if (name.endsWith('.enc') || name.endsWith('.tmp')) await rm(join(base, m.id, name), { recursive: true, force: true });
    }
  }
  async function clean(m) {
    forget(m.id);
    for (const index of m.items.keys()) forgetReplacement(`${m.id}/${index}`);
    // Commit delivery denial before removing any ciphertext. A later reader
    // will complete an interrupted purge, including unregistered artifacts.
    if (!m.cleaned) {
      m.cleaned = true;
      for (const i of m.items) if (i.storage === 'stored') i.storage = 'cleaned';
      await save(m);
    }
    await purge(m);
  }
  async function reconcile(m) {
    const abandoned = m.ended == null && !alive(m.owner);
    let changed = false;
    for (const i of m.items) {
      if (!abandoned && !(i.retryOwner && !alive(i.retryOwner))) continue;
      if (['running', 'queued'].includes(i.state)) {
        try { const f = await imageFile(m, i); i.storage = 'stored'; i.size = f.bytes.length + 29; i.state = 'success'; }
        catch (error) { i.state = 'unknown'; i.code = 'interrupted'; if (error.code !== 'ENOENT') i.storage = 'unreadable'; }
      }
      delete i.retryOwner;
      changed = true;
    }
    if (abandoned) { m.ended = clock(); m.interrupted = true; }
    if (changed) await save(m);
    expireInput(m);
    if (m.ended != null && clock() - m.ended >= 7 * DAY && !m.items.some(i => i.retryOwner)) {
      await rm(join(base, m.id), { recursive: true }); forget(m.id); fail(404);
    }
    if (m.blocked || m.contentRemoved || m.cleaned || (m.ended != null && clock() - m.ended >= DAY && !m.items.some(i => i.retryOwner))) await clean(m);
  }
  async function access(id, operation) {
    if (typeof id !== 'string' || !UUID.test(id)) fail(404);
    await key();
    return withTaskLock(locks, id, async () => {
      let m;
      try { m = JSON.parse((await open(id, manifest(id))).toString()); }
      catch (error) { if (error.code === 'ENOENT') fail(404); throw error; }
      await reconcile(m);
      return operation(m);
    });
  }
  function retryable(m, i) {
    return m.kind !== 'chat' && (!m.code || m.code === RETRY) && m.ended != null && !m.interrupted && !m.blocked && !m.cleaned && i.state === 'failed' && i.code === RETRY && !!i.slot && !i.receipt && !!executor;
  }
  function available(m, i) {
    return m.ended != null && (!m.interrupted || i.recovered === true) && !m.blocked && i.state === 'success' && i.storage === 'stored';
  }
  function canAttach(m, i) {
    return m.kind !== 'chat' && m.ended != null && !m.blocked && !m.cleaned && !i.retryOwner && i.state === 'unknown' && Boolean(i.receipt);
  }
  function view(m) {
    const items = m.items.map((i, index) => {
      const { state, attemptId, code, storage, queueMs, upstreamMs, downloadMs } = i;
      return { index, state, attemptId, previousAttempts: i.previousAttempts ?? [], code, reason: reason(code), inspection: m.blocked ? undefined : i.inspection, hasReceipt: !!i.receipt || !!i.hadReceipt, storage, queueMs, upstreamMs, downloadMs,
        download: available(m, i), recover: !m.blocked && m.ended != null && (available(m, i) || !!i.receipt),
        canAttach: canAttach(m, i), recovered: i.recovered === true,
        retry: retryable(m, i) && !!inputFor(m, index), needsInput: retryable(m, i) && !inputFor(m, index) && !!m.inputDigest };
    });
    return { id: m.id, cancelled: m.cancelled === true, revision: m.revision, kind: m.kind, requested: items.length, items, status: summary(m), code: m.code, reason: reason(m.code), canClean: m.ended != null && !m.blocked && !m.contentRemoved && !m.items.some(i => i.retryOwner),
      started: m.started, ended: m.ended, firstChunkAt: m.firstChunkAt, elapsedMs: Math.max(0, (m.ended ?? clock()) - m.started),
      completed: m.blocked ? 0 : items.filter(i => i.state === 'success').length };
  }
  async function stage(m, i, image) {
    const media = TYPES.indexOf(image?.media_type);
    const b64 = image?.b64_json;
    if (media < 0 || typeof b64 !== 'string' || !b64.length || b64.length > 96 * 1024 ** 2 || b64.length % 4 || /[^A-Za-z0-9+/=]/.test(b64)) fail(400);
    const bytes = Buffer.from(b64, 'base64');
    if (!bytes.length || bytes.toString('base64') !== b64) fail(400);
    i.inspection = inspection(image.inspection);
    const data = await seal(label(m, i), Buffer.concat([Buffer.from([media]), bytes]));
    try { await atomic(artifact(m, i), data); i.storage = 'stored'; i.size = data.length; }
    catch { i.storage = 'write_failed'; }
  }
  async function block(m) {
    delete m.settings; delete m.inputDigest;
    m.blocked = true; m.ended ??= clock(); m.code = 'policy_blocked';
    for (const i of m.items) { i.state = 'failed'; i.code = m.code; delete i.retryOwner; delete i.receipt; delete i.inspection; }
    for (const i of m.items.keys()) forgetReplacement(`${m.id}/${i}`);
    forget(m.id); await save(m); await clean(m);
  }
  async function ids() { await key(); return (await readdir(base)).filter(id => UUID.test(id)); }
  async function scan(fn) {
    const result = [];
    for (const id of await ids()) {
      try { result.push(await access(id, fn)); }
      catch (error) { if (error.status !== 404) throw error; }
    }
    return result;
  }
  async function prune(includeViews = false) {
    const entries = await scan(m => ({ id: m.id, ended: m.ended, active: m.items.some(i => i.retryOwner),
      task: includeViews ? view(m) : undefined,
      size: m.items.reduce((n, i) => n + (i.storage === 'stored' ? i.size : 0), 0) }));
    let total = entries.reduce((n, e) => n + e.size, 0);
    for (const e of entries.filter(e => e.ended != null && !e.active && e.size).sort((a, b) => a.ended - b.ended)) {
      if (total <= quotaBytes) break;
      try {
        await access(e.id, async m => {
          if (!m.items.some(i => i.retryOwner)) { await clean(m); total -= e.size; }
          if (includeViews) e.task = view(m);
        });
      } catch (error) { if (error.status !== 404) throw error; delete e.task; }
    }
    const maxCap = Number.isSafeInteger(maxTasks) && maxTasks > 0 ? maxTasks : 300;
    const removable = entries.filter(e => e.ended != null && !e.active).sort((a, b) => a.ended - b.ended);
    let excess = entries.length - maxCap;
    for (const e of removable) {
      if (excess <= 0) break;
      try {
        forget(e.id);
        await rm(join(base, e.id), { recursive: true, force: true });
        delete e.task;
        excess--;
      } catch {}
    }
    if (includeViews) return entries.map(e => e.task).filter(Boolean).sort((a, b) => b.started - a.started);
  }
  async function file(id, index) {
    return access(id, async m => {
      const i = itemAt(m, index);
      if (!available(m, i)) fail();
      try { return await imageFile(m, i); }
      catch { i.storage = 'unreadable'; await save(m); fail(); }
    });
  }
  let maintenance;
  const timer = setInterval(() => {
    maintenance ??= prune().catch(() => { /* Retry on the next sweep. */ })
      .finally(() => { maintenance = undefined; });
  }, maintenanceMs).unref();
  return {
    async start({ kind, model, requested = 1, input }) {
      if (!['chat', 'image', 'edit'].includes(kind) || !Number.isInteger(requested) || requested < 1 || requested > 100 || (kind === 'chat' && requested !== 1)) fail(400);
      const id = randomUUID();
      const entry = input != null && kind !== 'chat' ? { input: normalizeInput(input) } : null;
      await key(); await mkdir(join(base, id), { mode: 0o700 });
      const items = Array.from({ length: requested }, () => ({ attemptId: randomUUID(), state: 'queued', storage: 'never' }));
      await save({ id, kind, model, settings: entry && inputSettings(entry.input), inputDigest: entry && inputDigest(entry.input), items, revision: 0, started: clock(), owner: processOwner });
      if (entry) inputs.set(id, entry);
      return id;
    },
    async updateItem(id, index, patch) {
      return access(id, async m => {
        const i = itemAt(m, index);
        if (POLICY.includes(patch.code) || patch.state === 'blocked') { await block(m); return; }
        if (m.ended != null || !STATES.includes(patch.state)) fail();
        if (patch.failover === true && patch.state === 'running' && i.state !== 'success') {
          if (patch.slot != null && (typeof patch.slot !== 'string' || !patch.slot.length || patch.slot.length > 256)) fail(400);
          if (i.attemptId) {
            i.previousAttempts ??= [];
            i.previousAttempts.push(i.attemptId);
            if (i.previousAttempts.length > 10) i.previousAttempts = i.previousAttempts.slice(-10);
          }
          i.attemptId = randomUUID();
          if (patch.slot != null) i.slot = patch.slot;
          delete i.code;
          delete i.receipt;
          i.state = 'running';
          await save(m);
          return;
        }
        if (!['queued', 'running'].includes(i.state) && i.state !== patch.state) fail();
        if (patch.slot != null) {
          if (typeof patch.slot !== 'string' || !patch.slot.length || patch.slot.length > 256 || (i.slot && patch.slot !== i.slot)) fail(400);
          i.slot = patch.slot;
        }
        if (patch.receipt != null) {
          if (typeof patch.receipt !== 'string' || !UUID.test(patch.receipt) || (i.receipt && patch.receipt !== i.receipt)) fail(400);
          i.receipt = patch.receipt;
        }
        if (patch.code != null && i.code && i.code !== codeOf(patch.code)) fail();
        if (i.state === 'running' && patch.state === 'queued') fail();
        if (patch.code != null) i.code = codeOf(patch.code);
        for (const k of ['queueMs', 'upstreamMs', 'downloadMs']) if (patch[k] != null) {
          if (!Number.isSafeInteger(patch[k]) || patch[k] < 0) fail(400);
          i[k] = patch[k];
        }
        if (patch.image) {
          if (patch.state !== 'success' || m.kind === 'chat') fail(400);
          await stage(m, i, patch.image);
        }
        i.state = patch.state;
        await save(m);
      });
    },
    markFirstChunk(id) { return access(id, async m => {
      if (m.kind !== 'chat' || m.ended != null) fail();
      if (m.firstChunkAt == null) { m.firstChunkAt = clock(); await save(m); }
      return m.firstChunkAt;
    }); },
    async finish(id, { status, code } = {}) {
      const staged = await access(id, async m => {
        if (!m.blocked && (POLICY.includes(code) || status === 'blocked')) { await block(m); return; }
        if (m.ended != null) return;
        m.ended = clock();
        if (status === 'cancelled') m.cancelled = true;
        if (code) m.code = codeOf(code);
        for (const i of m.items) if (['queued', 'running'].includes(i.state)) {
          if (status === 'cancelled' || status === 'failed') i.state = status;
          else i.state = m.kind === 'chat' && !code ? 'success' : 'unknown';
        }
        await save(m); expireInput(m);
        return m.items.some(i => i.storage === 'stored');
      });
      if (staged) await prune();
    },
    async replaceInput(id, index, revision, input, legacyDefaults) {
      return access(id, async m => {
        const i = itemAt(m, index);
        if (!retryable(m, i)) fail();
        let candidate = normalizeInput({ ...m.settings, ...input });
        for (const field of ['images', 'masks']) {
          if (!input[field] && m.settings?.[field]?.length) fail();
          for (const [n, f] of (candidate[field] ?? []).entries()) Object.assign(f, m.settings?.[field]?.[n]);
        }
        if (m.inputDigest !== inputDigest(candidate)) {
          if (m.settings || !legacyDefaults) fail();
          // Older manifests kept only the digest, model and batch count.
          candidate = normalizeInput({ ...legacyDefaults, model: m.model ?? legacyDefaults.model, n: m.items.length, ...input });
          if (m.inputDigest !== inputDigest(candidate)) fail();
        }
        const k = `${id}/${index}`;
        if (replacements.get(k)?.revision === revision && inputFor(m, index)) return view(m);
        if (m.revision !== revision || inputFor(m, index)) fail();
        await save(m);
        replacements.set(k, { revision, input: candidate, until: clock() + DAY / 48,
          timer: setTimeout(() => forgetReplacement(k), DAY / 48).unref() });
        return view(m);
      });
    },
    async attachRecovered(id, index, revision, image) {
      const task = await access(id, async m => {
        const item = itemAt(m, index);
        if (m.revision !== revision || !canAttach(m, item)) fail();
        await stage(m, item, image);
        if (item.storage !== 'stored') fail(507);
        item.state = 'success';
        item.recovered = true;
        delete item.code;
        await save(m);
        return view(m);
      });
      await prune();
      return task;
    },
    async cleanup(id, revision) {
      return access(id, async m => {
        if (m.revision !== revision || m.ended == null || m.items.some(i => i.retryOwner)) fail();
        forget(id);
        for (const [index, i] of m.items.entries()) {
          forgetReplacement(`${id}/${index}`);
          if (i.receipt) i.hadReceipt = true;
          delete i.receipt; delete i.inspection;
        }
        delete m.settings; delete m.inputDigest;
        m.contentRemoved = true;
        await save(m); await clean(m);
        return view(m);
      });
    },
    detail: id => access(id, view),
    list: () => prune(true),
    file, prune,
    async act(id, index, action, { revision } = {}) {
      const run = executor;
      let job;
      const result = await access(id, async m => {
        const i = itemAt(m, index);
        if (action === 'retry' && i.retryOwner && revision === i.retryRevision) return { attemptId: i.attemptId };
        if (revision !== m.revision || m.ended == null || m.blocked || i.retryOwner) fail();
        if (action === 'recover') {
          if (available(m, i)) return { file: true };
          if (i.receipt) return { url: `https://chatgpt.com/c/${i.receipt}` };
          fail();
        }
        if (action !== 'retry' || !retryable(m, i) || !inputFor(m, index) || !run) fail();
        const attemptId = randomUUID();
        (i.previousAttempts ??= []).push({ attemptId: i.attemptId, state: i.state, code: i.code,
          queueMs: i.queueMs, upstreamMs: i.upstreamMs, downloadMs: i.downloadMs });
        delete i.queueMs; delete i.upstreamMs; delete i.downloadMs;
        i.attemptId = attemptId; i.retryRevision = revision; i.retryOwner = processOwner; i.state = 'running'; delete i.code;
        job = { action, taskId: id, index, slot: i.slot, input: { ...structuredClone(inputFor(m, index)), n: 1 }, signal: new AbortController().signal,
          onProgress: async ({ receipt, queueMs, upstreamMs, downloadMs } = {}) => access(id, async current => {
            const item = itemAt(current, index);
            if (current.blocked || item.attemptId !== attemptId || !item.retryOwner) fail();
            if (receipt != null) {
              if (typeof receipt !== 'string' || !UUID.test(receipt) || (item.receipt && item.receipt !== receipt)) fail(400);
              item.receipt = receipt;
            }
            for (const [k, value] of Object.entries({ queueMs, upstreamMs, downloadMs })) if (value != null) {
              if (!Number.isSafeInteger(value) || value < 0) fail(400);
              item[k] = value;
            }
            await save(current);
          }) };
        await save(m);
        return { attemptId };
      });
      if (job) {
        let image, errorCode;
        try { ({ image } = await run(job)); } catch (error) { errorCode = codeOf(error?.code); }
        await access(id, async m => {
          const i = itemAt(m, index);
          if (m.blocked || i.attemptId !== result.attemptId || !i.retryOwner) return;
          if (POLICY.includes(errorCode)) { await block(m); return; }
          if (image) {
            try { await stage(m, i, image); i.state = 'success'; }
            catch { errorCode = 'unknown'; }
          } else errorCode ??= 'unknown';
          if (i.receipt && errorCode === RETRY) errorCode = 'unknown';
          if (errorCode) { i.code = errorCode; i.state = errorCode === 'unknown' || errorCode === 'result_unknown' ? 'unknown' : 'failed'; }
          delete i.retryOwner; await save(m);
        });
        await prune();
      }
      return result;
    },
    close() { clearInterval(timer); for (const id of inputs.keys()) forget(id); for (const k of replacements.keys()) forgetReplacement(k); return maintenance; },
  };
}
