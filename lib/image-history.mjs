import { open } from "node:fs/promises";

export const IMAGE_HISTORY_DAYS = 30;
const DAY_MS = 86_400_000;
const BEIJING_OFFSET_MS = 8 * 3_600_000;

function beijingDate(ms) {
  return new Date(ms + BEIJING_OFFSET_MS).toISOString().slice(0, 10);
}

function normalizeCount(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

export function normalizeImageHistory(value) {
  const coverageFrom = typeof value?.coverageFrom === "string" && Date.parse(value.coverageFrom);
  if (!Number.isFinite(coverageFrom)) return null;
  const counts = {};
  const entries = Object.entries(value.counts || {})
    .filter(([date]) => /^\d{4}-\d{2}-\d{2}$/.test(date))
    .sort(([a], [b]) => a.localeCompare(b));
  for (const [date, entry] of entries.slice(-IMAGE_HISTORY_DAYS)) {
    counts[date] = { success: normalizeCount(entry?.success), failed: normalizeCount(entry?.failed) };
  }
  return { coverageFrom: new Date(coverageFrom).toISOString(), counts };
}

async function readLog(file) {
  let handle;
  try { handle = await open(file, "r"); }
  catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
  try {
    const stat = await handle.stat();
    return { text: await handle.readFile("utf8"), dev: stat.dev, ino: stat.ino };
  } finally { await handle.close(); }
}

export async function readImageHistory(eventsFile, nowMs) {
  const history = { coverageFrom: null, counts: {} };
  if (!eventsFile) return history;
  const logs = await Promise.all([readLog(`${eventsFile}.1`), readLog(eventsFile)]);
  const firstDate = beijingDate(nowMs - (IMAGE_HISTORY_DAYS - 1) * DAY_MS);
  const files = new Set();
  let earliest = Infinity;
  for (const log of logs) {
    if (!log) continue;
    // Opening the current log during rotation can return the archived inode.
    const identity = `${log.dev}:${log.ino}`;
    if (files.has(identity)) continue;
    files.add(identity);
    for (const line of log.text.split("\n")) {
      let event;
      try { event = JSON.parse(line); } catch { continue; }
      if (!["image_call", "quota_sweep", "quota_sweep_done"].includes(event?.event) || typeof event.t !== "string") continue;
      const ms = Date.parse(event.t);
      if (!Number.isFinite(ms) || ms > nowMs) continue;
      earliest = Math.min(earliest, ms);
      const date = beijingDate(ms);
      if (date < firstDate || event.event !== "image_call" || typeof event.ok !== "boolean") continue;
      const bucket = history.counts[date] ??= { success: 0, failed: 0 };
      bucket[event.ok ? "success" : "failed"]++;
    }
  }
  if (Number.isFinite(earliest)) history.coverageFrom = new Date(earliest).toISOString();
  return history;
}

export function recordImageHistory(history, eventTime, success, count) {
  const current = new Date(eventTime).toISOString();
  if (!history.coverageFrom || current < history.coverageFrom) history.coverageFrom = current;
  const date = beijingDate(eventTime);
  const bucket = history.counts[date] ??= { success: 0, failed: 0 };
  bucket[success ? "success" : "failed"] += success ? count : 1;
  const firstDate = beijingDate(eventTime - (IMAGE_HISTORY_DAYS - 1) * DAY_MS);
  for (const key of Object.keys(history.counts)) {
    if (key < firstDate) delete history.counts[key];
  }
}

export function summarizeImageHistory(history, days, nowMs) {
  const coverageDate = history.coverageFrom ? beijingDate(Date.parse(history.coverageFrom)) : null;
  const totals = { success: 0, failed: 0 };
  const daily = Array.from({ length: days }, (_, index) => {
    const date = beijingDate(nowMs - (days - index - 1) * DAY_MS);
    if (!coverageDate || date < coverageDate) return { date, success: null, failed: null };
    const { success = 0, failed = 0 } = history.counts[date] || {};
    totals.success += success;
    totals.failed += failed;
    return { date, success, failed };
  });
  return { timeZone: "Asia/Shanghai", coverageFrom: history.coverageFrom, days: daily, totals };
}
