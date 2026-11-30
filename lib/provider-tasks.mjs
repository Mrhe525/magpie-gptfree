import { observeChatResponse } from './task-response.mjs';

function storageError() {
  return Response.json({ error: { code: 'task_storage_unavailable', message: '任务记录无法写入。请检查本机磁盘空间和权限。' } }, { status: 507 });
}

async function finish(store, id, details) {
  // A completed image in memory must still reach the caller when storage fills.
  try { await store.finish(id, details); } catch { /* Incomplete files stay private until reconciliation. */ }
}

export async function recordImageRequest(store, request, isEdit, signal, run) {
  if (!store) return run();
  let id;
  try { id = await store.start({ kind: isEdit ? 'edit' : 'image', model: request.model, requested: request.n, input: request }); }
  catch { return storageError(); }
  try {
    const response = await run((index, patch) => store.updateItem(id, index, patch));
    let code;
    if (!response.ok) {
      const payload = await response.clone().json().catch(() => null);
      code = payload?.error?.code || 'request_failed';
      if (['worker_start_failed', 'dependencies_missing'].includes(code)) code = 'local_pre_submit_failure';
    }
    await finish(store, id, { status: response.ok ? 'complete' : 'failed', code });
    return response;
  } catch (err) {
    const cancelled = signal?.aborted || err?.name === 'AbortError';
    await finish(store, id, { status: cancelled ? 'cancelled' : 'failed', code: cancelled ? 'cancelled' : 'request_failed' });
    throw err;
  }
}

export async function recordChatRequest(store, model, signal, run) {
  if (!store) return run();
  let id;
  try { id = await store.start({ kind: 'chat', model, requested: 1 }); }
  catch { return storageError(); }
  try {
    const response = await run();
    if (response.ok && response.body) return observeChatResponse(response, store, id, signal);
    await finish(store, id, { status: response.ok ? 'complete' : 'failed', code: response.ok ? undefined : `http_${response.status}` });
    return response;
  } catch (err) {
    const cancelled = signal?.aborted || err?.name === 'AbortError';
    await finish(store, id, { status: cancelled ? 'cancelled' : 'failed', code: cancelled ? 'cancelled' : 'request_failed' });
    throw err;
  }
}
