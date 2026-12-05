// Public event log projection & unified serialized writer, shared by both writers and the GUI reader.
import { appendFile, mkdir, rename, stat } from "node:fs/promises";
import { dirname } from "node:path";

const MAX_EVENTS_BYTES = 2 * 1024 * 1024;
let sharedEventQueue = Promise.resolve();

export function publicPoolEvent(entry) {
  if (!["image_call", "text_call", "quota_sweep", "quota_sweep_done"].includes(entry?.event)) return null;
  const result = { event: entry.event };
  if (typeof entry.t === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(entry.t)) result.t = entry.t;
  if (typeof entry.slot === "string" && /^s[0-9a-f]{10}$/.test(entry.slot)) result.slot = entry.slot;
  for (const key of ["ok", "aborted", "rateLimited"]) {
    if (typeof entry[key] === "boolean") result[key] = entry[key];
  }
  for (const key of ["ok", "rateLimited", "accounts", "checked", "failed", "skipped", "status", "retryAfter", "pooled", "tried", "durationMs", "renewed", "renewFailed", "deactivated"]) {
    if (Number.isSafeInteger(entry[key]) && entry[key] >= 0) result[key] = entry[key];
  }
  if ([
    "unauthorized", "authorization_required", "account_deactivated",
    "rate_limited", "rate_limit_exceeded", "image_quota_exhausted", "forbidden",
    "timeout", "worker_timeout", "stream_timeout",
    "worker_start_failed", "worker_crashed", "worker_error", "invalid_worker_output",
    "dependencies_missing", "cloudflare_challenge", "arkose_required",
    "estuary_download_failed", "upstream_error", "upstream_bad_request",
    "upstream_text_reply", "upstream_http_error", "upstream_unavailable",
    "upstream_502", "upstream_503", "upstream_504", "content_policy_violation",
    "model_not_found", "invalid_token", "cancelled", "proxy_error",
    "result_unknown", "network_error",
  ].includes(entry.code)) result.code = entry.code;
  return result;
}

/**
 * Append one sanitized JSONL audit event via a single process-wide serialized
 * queue so concurrent image calls, text calls, and quota sweeps never race on
 * the 2 MiB log rotation rename. Never throws.
 */
export function appendPoolEvent(entry, { file, eventTime = Date.now() } = {}) {
  if (!file) return Promise.resolve();
  const projected = publicPoolEvent({ ...entry, t: new Date(eventTime).toISOString() });
  if (!projected) return Promise.resolve();
  const line = JSON.stringify(projected) + "\n";
  sharedEventQueue = sharedEventQueue.then(async () => {
    try {
      let size = 0;
      try { size = (await stat(file)).size; } catch {}
      if (size > MAX_EVENTS_BYTES) {
        await rename(file, file + ".1").catch(() => {});
      }
      await mkdir(dirname(file), { recursive: true, mode: 0o700 }).catch(() => {});
      await appendFile(file, line, { mode: 0o600 });
    } catch {
      // An unwritable log must never break requests or sweeps.
    }
  }, () => {});
  return sharedEventQueue;
}
