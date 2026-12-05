// Public event log projection, shared by both writers and the GUI reader.
export function publicPoolEvent(entry) {
  if (!["image_call", "quota_sweep", "quota_sweep_done"].includes(entry?.event)) return null;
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
    "rate_limited", "image_quota_exhausted", "forbidden",
    "timeout", "worker_timeout", "stream_timeout",
    "worker_start_failed", "worker_crashed", "worker_error",
    "dependencies_missing", "cloudflare_challenge", "arkose_required",
    "estuary_download_failed", "upstream_error", "upstream_502",
    "upstream_503", "upstream_504", "content_policy_violation",
    "result_unknown", "network_error",
  ].includes(entry.code)) result.code = entry.code;
  return result;
}
