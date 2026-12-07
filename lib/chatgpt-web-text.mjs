import { spawn } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { accountCapabilities, beginObservation } from "./pool-capabilities.mjs";
import { accessTokenState } from "./credentials.mjs";
import { workerPython } from "./dsh-http-auth.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { sanitizeStatsMessage } from "./pool-stats.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const WEB_TEXT_WORKER = path.resolve(__dirname, "..", "python", "web_text_worker.py");

export const DEFAULT_WEB_TEXT_MODEL = "gpt-5.6-luna";

// Client-supported aliases for user-initiated Web text requests.
export const WEB_TEXT_MODEL_SPECS = Object.freeze([
  { id: "gpt-6-luna", name: "GPT-6 Luna", reasoning: false },
  { id: "gpt-5.6-luna", name: "GPT-5.6 Luna", reasoning: false },
  { id: "gpt-5.6-terra", name: "GPT-5.6 Terra", reasoning: true },
  { id: "gpt-6", name: "GPT-6", reasoning: false },
  { id: "gpt-5-6", name: "GPT-5.6", reasoning: false },
  { id: "gpt-6-mini", name: "GPT-6 Mini", reasoning: false },
  { id: "gpt-5-6-mini", name: "GPT-5.6 Mini", reasoning: false },
  { id: "gpt-6-t-mini", name: "GPT-6 Thinking Mini", reasoning: true },
  { id: "gpt-5-6-t-mini", name: "GPT-5.6 Thinking Mini", reasoning: true },
  { id: "auto", name: "ChatGPT Auto", reasoning: false },
]);

const MAX_STDERR_BYTES = 16 * 1024;
const DEFAULT_COOLDOWN_SECS = 60;
const MAX_COOLDOWN_ENTRIES = 1024;

// Process-local short-term rate-limit memory for text calls so 429'd accounts rotate cleanly
// without touching persistent imageQuota counters in pool-stats.json.
const textCooldownUntil = new Map();

export class WebTextHttpError extends Error {
  constructor(status, message, code = "upstream_error", retryAfter = null) {
    super(message);
    this.name = "WebTextHttpError";
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

export function clearTextCooldowns() {
  textCooldownUntil.clear();
}

function getSlotCooldownUntil(email) {
  const tag = accountSlotTag(email);
  if (!tag) return 0;
  const until = textCooldownUntil.get(tag) || 0;
  if (until && until <= Date.now()) {
    textCooldownUntil.delete(tag);
    return 0;
  }
  return until;
}

function setSlotCooldown(email, retryAfter) {
  const tag = accountSlotTag(email);
  if (!tag) return;
  const secs = Number(retryAfter);
  const waitMs = (Number.isFinite(secs) && secs > 0 ? Math.min(secs, 3600) : DEFAULT_COOLDOWN_SECS) * 1000;
  if (textCooldownUntil.size >= MAX_COOLDOWN_ENTRIES) {
    const oldestKey = textCooldownUntil.keys().next().value;
    if (oldestKey) textCooldownUntil.delete(oldestKey);
  }
  textCooldownUntil.set(tag, Date.now() + waitMs);
}

export function buildWebTextModelCatalog(baseURL) {
  const catalog = {};
  for (const spec of WEB_TEXT_MODEL_SPECS) {
    catalog[spec.id] = {
      id: spec.id,
      providerID: "gptfree-pool",
      name: spec.name,
      api: { id: spec.id, url: baseURL, npm: "@ai-sdk/openai" },
      status: "active",
      capabilities: {
        temperature: true,
        reasoning: spec.reasoning,
        attachment: false,
        toolcall: false,
        input: { text: true, audio: false, image: false, video: false, pdf: false },
        output: { text: true, audio: false, image: false, video: false, pdf: false },
        interleaved: false,
      },
      free: true,
      cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
      limit: { context: 128000, output: 16384 },
      options: {},
      ...(spec.reasoning ? { variants: { low: {}, medium: {}, high: {} } } : {}),
    };
  }
  return catalog;
}

export function normalizeRequestedTextModel(model) {
  let raw = String(model || "").trim();
  if (raw.startsWith("gptfree-pool/")) {
    raw = raw.slice("gptfree-pool/".length).trim();
  }
  return raw || DEFAULT_WEB_TEXT_MODEL;
}

function normalizeThinkingEffort(effort) {
  const val = String(effort || "").trim().toLowerCase();
  if (!val || val === "none" || val === "minimal") return "";
  if (val === "max") return "xhigh";
  if (["low", "medium", "high", "xhigh"].includes(val)) return val;
  return "";
}

function extractMessageContentText(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  const parts = [];
  for (const part of content) {
    if (typeof part === "string") {
      if (part) parts.push(part);
      continue;
    }
    if (!part || typeof part !== "object") continue;
    const kind = String(part.type || "").toLowerCase();
    if (
      (kind === "input_text" || kind === "output_text" || kind === "text" || !kind)
      && typeof part.text === "string"
      && part.text
    ) {
      parts.push(part.text);
    }
  }
  return parts.join("\n");
}

function appendTextMessage(messages, role, content) {
  const text = String(content || "");
  if (!text.trim()) return;
  const normalizedRole = ["system", "developer", "user", "assistant"].includes(role)
    ? role
    : "user";
  const prev = messages[messages.length - 1];
  if (prev && prev.role === normalizedRole) {
    prev.content = `${prev.content}\n\n${text}`;
    return;
  }
  messages.push({ role: normalizedRole, content: text });
}

export function requiredTextCapabilities(body) {
  const required = new Set();
  const supplied = (value) => value != null && (!Array.isArray(value) || value.length > 0);
  if (supplied(body.tools)) {
    required.add("tools");
    if (!Array.isArray(body.tools) || body.tools.some((tool) => tool?.type !== "function")) required.add("non_function_tool");
  }
  if (supplied(body.functions) || body.function_call) required.add("legacy_function");
  if (body.tool_choice && !["auto", "none"].includes(body.tool_choice)) {
    if (body.tool_choice === "required") required.add("required_tool");
    else if (body.tool_choice?.type === "function" && typeof body.tool_choice.name === "string") required.add("specified_tool");
    else required.add("unsupported_tool_choice");
  }
  if (supplied(body.attachments) || supplied(body.messages)) required.add("attachment");
  if (body.input != null && !Array.isArray(body.input) && typeof body.input !== "string") required.add("attachment");
  const inspectPart = (part) => {
    if (typeof part === "string") return;
    if (part?.image_url || ["image", "input_image", "image_url"].includes(part?.type)) required.add("image");
    else if (part?.type === "input_file") required.add("file");
    else if (part?.type === "input_audio") required.add("audio");
    else if (!(typeof part?.text === "string" && [undefined, "text", "input_text", "output_text"].includes(part.type))) required.add("attachment");
  };
  for (const item of Array.isArray(body.input) ? body.input : []) {
    if (typeof item === "string") continue;
    if (supplied(item?.attachments)) required.add("attachment");
    if (supplied(item?.tool_calls) || item?.function_call || item?.role === "tool") required.add("legacy_function");
    if (["function_call", "function_call_output"].includes(item?.type)) {
      required.add("tools");
      if (Array.isArray(item.output)) item.output.forEach(inspectPart);
      continue;
    }
    if (item?.type === "item_reference") required.add("item_reference");
    if (item?.type === "reasoning" || item?.type === "item_reference") continue;
    if (item?.type && item.type !== "message") inspectPart(item);
    if (item?.content === undefined || (typeof item.content !== "string" && !Array.isArray(item.content))) required.add("attachment");
    else if (Array.isArray(item.content)) item.content.forEach(inspectPart);
    else inspectPart(item.content);
  }
  return [...required];
}

export function extractWebTextRequest(rawBody) {
  let parsed;
  try {
    parsed = typeof rawBody === "string" || Buffer.isBuffer(rawBody)
      ? JSON.parse(String(rawBody))
      : rawBody;
  } catch {
    throw new WebTextHttpError(400, "Invalid Responses request JSON", "invalid_request");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new WebTextHttpError(400, "Responses request body must be a JSON object", "invalid_request");
  }

  const required = requiredTextCapabilities(parsed);
  if (required.length) throw new WebTextHttpError(400, `网页纯文本不支持：${required.join(", ")}`, "unsupported_capability");
  const requestedModel = String(parsed.model || DEFAULT_WEB_TEXT_MODEL).trim() || DEFAULT_WEB_TEXT_MODEL;
  const model = normalizeRequestedTextModel(requestedModel);
  const stream = parsed.stream === true;
  const thinkingEffort = normalizeThinkingEffort(
    parsed.reasoning?.effort ?? parsed.reasoning_effort ?? "",
  );

  const messages = [];
  const instructions = typeof parsed.instructions === "string" ? parsed.instructions.trim() : "";

  if (typeof parsed.input === "string") {
    appendTextMessage(messages, "user", parsed.input);
  } else if (Array.isArray(parsed.input)) {
    for (const item of parsed.input) {
      if (typeof item === "string") {
        appendTextMessage(messages, "user", item);
        continue;
      }
      if (!item || typeof item !== "object") continue;
      const itemType = String(item.type || "").toLowerCase();
      if (itemType === "reasoning" || itemType === "item_reference") {
        continue;
      }
      const role = String(item.role || "user").toLowerCase();
      const text = extractMessageContentText(item.content);
      appendTextMessage(messages, role === "tool" ? "user" : role, text);
    }
  }

  if (instructions) {
    const first = messages[0];
    const hasSameSystem = first
      && (first.role === "system" || first.role === "developer")
      && first.content.trim() === instructions;
    if (!hasSameSystem) {
      messages.unshift({ role: "system", content: instructions });
    }
  }

  if (!messages.length) {
    throw new WebTextHttpError(400, "Request input must contain at least one non-empty message", "invalid_request");
  }

  let charCount = 0;
  for (const m of messages) charCount += m.content.length;

  return {
    model,
    requestedModel,
    stream,
    messages,
    thinkingEffort,
    estimatedInputTokens: Math.max(1, Math.ceil(charCount / 4)),
  };
}

function abortError() {
  const err = new Error("Aborted");
  err.name = "AbortError";
  return err;
}

export function createWebTextWorkerPool({
  python = workerPython,
  workerPath = WEB_TEXT_WORKER,
  maxWorkers = 2,
  maxConcurrencyPerWorker = 8,
  idleTtlMs = 300_000,
  maxJobsPerWorker = 200,
} = {}) {
  const slots = new Set();
  const waiters = new Set();
  let liveCount = 0;
  let reqSeq = 0;
  const MAX_ABANDONED = 3;

  function setIdleRef(slot, idle) {
    if (idle) {
      slot.child.unref?.();
      slot.child.stdout?.unref?.();
      slot.child.stderr?.unref?.();
      slot.child.stdin?.unref?.();
    } else {
      slot.child.ref?.();
      slot.child.stdout?.ref?.();
      slot.child.stderr?.ref?.();
      slot.child.stdin?.ref?.();
    }
  }

  function slotLoad(slot) {
    return slot.inFlight.size + slot.reserved;
  }

  function destroySlot(slot) {
    if (!slot || slot.dead) return;
    slot.dead = true;
    clearTimeout(slot.idleTimer);
    slots.delete(slot);
    liveCount = Math.max(0, liveCount - 1);
    try { slot.child.kill(); } catch {}
  }

  function armIdleTimer(slot) {
    clearTimeout(slot.idleTimer);
    slot.idleTimer = setTimeout(() => {
      if (slotLoad(slot) === 0) destroySlot(slot);
    }, idleTtlMs);
    slot.idleTimer.unref?.();
  }

  function pickSlot() {
    let best = null;
    let bestLoad = Infinity;
    for (const slot of slots) {
      if (slot.dead || slot.retiring) continue;
      const load = slotLoad(slot);
      if (load >= maxConcurrencyPerWorker) continue;
      if (load < bestLoad) {
        best = slot;
        bestLoad = load;
        if (load === 0) break;
      }
    }
    return best;
  }

  function failAll(slot, payload) {
    const entries = [...slot.inFlight.values()];
    slot.inFlight.clear();
    for (const entry of entries) entry.finish(null, payload);
  }

  async function spawnSlot() {
    liveCount++;
    const command = await python();
    const child = spawn(command, [workerPath, "--serve-stdio", "--multiplex", `--threads=${Math.min(16, maxConcurrencyPerWorker + 2)}`], {
      stdio: ["pipe", "pipe", "pipe"],
      shell: false,
      windowsHide: true,
      env: {
        ...process.env,
        PYTHONDONTWRITEBYTECODE: "1",
        PYTHONUNBUFFERED: "1",
        PYTHONIOENCODING: "utf-8",
        PYTHONUTF8: "1",
      },
    });
    const slot = {
      child,
      jobs: 0,
      reserved: 0,
      abandoned: 0,
      dead: false,
      retiring: false,
      idleTimer: null,
      inFlight: new Map(),
      stdoutBuf: "",
      stderr: "",
    };
    slots.add(slot);

    const handleLine = (rawLine) => {
      const line = String(rawLine || "").trim();
      if (!line) return;
      let parsed;
      try { parsed = JSON.parse(line); } catch { return; }
      if (!parsed || typeof parsed !== "object") return;
      const reqId = typeof parsed._req_id === "string" ? parsed._req_id : "";
      const entry = reqId ? slot.inFlight.get(reqId) : null;
      if (!entry) return;
      if (parsed.type === "delta" && typeof parsed.delta === "string" && parsed.delta) {
        entry.accumulated += parsed.delta;
        try { entry.onDelta?.(parsed.delta, parsed); } catch {}
        return;
      }
      if (parsed.type === "done" || parsed.ok === true) {
        entry.finish(null, {
          ok: true,
          text: typeof parsed.text === "string" ? parsed.text : entry.accumulated,
          conversation_id: parsed.conversation_id || "",
          model: parsed.model || entry.model || "",
        });
        return;
      }
      if (parsed.type === "error" || parsed.ok === false) {
        entry.finish(null, parsed);
      }
    };

    child.stdout.on("data", (chunk) => {
      slot.stdoutBuf += chunk.toString("utf-8");
      let idx = slot.stdoutBuf.indexOf("\n");
      while (idx !== -1) {
        const line = slot.stdoutBuf.slice(0, idx);
        slot.stdoutBuf = slot.stdoutBuf.slice(idx + 1);
        handleLine(line);
        idx = slot.stdoutBuf.indexOf("\n");
      }
    });
    child.stderr.on("data", (chunk) => {
      if (slot.stderr.length < MAX_STDERR_BYTES) {
        slot.stderr += chunk.toString("utf-8").slice(0, MAX_STDERR_BYTES - slot.stderr.length);
      }
    });
    child.stdin.on("error", () => {});
    child.once("error", (err) => {
      destroySlot(slot);
      failAll(slot, {
        ok: false,
        http_status: 502,
        error_code: "worker_spawn_failed",
        error: sanitizeStatsMessage(err.message) || "Failed to launch web text worker",
      });
      drain();
    });
    child.once("close", (code) => {
      destroySlot(slot);
      failAll(slot, {
        ok: false,
        http_status: 502,
        error_code: "worker_failed",
        error: sanitizeStatsMessage(slot.stderr) || `Web text worker exited with code ${code}`,
      });
      drain();
    });
    return slot;
  }

  function drain() {
    while (waiters.size > 0) {
      const existing = pickSlot();
      const canSpawn = (!existing || slotLoad(existing) > 0) && liveCount < maxWorkers;
      if (!existing && !canSpawn) break;
      const waiter = waiters.values().next().value;
      waiters.delete(waiter);
      waiter.detach();
      if (existing && (slotLoad(existing) === 0 || !canSpawn)) {
        clearTimeout(existing.idleTimer);
        setIdleRef(existing, false);
        existing.reserved++;
        waiter.resolve(existing);
      } else {
        spawnSlot().then((slot) => {
          slot.reserved++;
          waiter.resolve(slot);
          drain();
        }, (err) => {
          liveCount = Math.max(0, liveCount - 1);
          waiter.reject(err);
          drain();
        });
      }
    }
  }

  function acquire(signal) {
    return new Promise((resolve, reject) => {
      const waiter = {
        resolve,
        reject,
        detach: () => signal?.removeEventListener("abort", onAbort),
      };
      const onAbort = () => {
        waiters.delete(waiter);
        reject(abortError());
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      waiters.add(waiter);
      drain();
    });
  }

  function release(slot) {
    if (!slot || slot.dead) { drain(); return; }
    if (slot.jobs >= maxJobsPerWorker || slot.retiring) {
      slot.retiring = true;
      if (slotLoad(slot) === 0) destroySlot(slot);
      drain();
      return;
    }
    if (slotLoad(slot) === 0) {
      setIdleRef(slot, true);
      armIdleTimer(slot);
    }
    drain();
  }

  function sendCancel(slot, reqId) {
    try {
      if (!slot.dead && slot.child?.stdin?.writable) {
        slot.child.stdin.write(JSON.stringify({ _cancel_id: reqId }) + "\n", "utf8");
      }
    } catch {}
  }

  async function run(payload, { signal, timeout = 180_000, onDelta } = {}) {
    if (signal?.aborted) throw abortError();
    const slot = await acquire(signal);
    try {
      slot.reserved = Math.max(0, slot.reserved - 1);
      if (signal?.aborted) throw abortError();
      slot.jobs++;
      const reqId = `t${++reqSeq}`;
      const serialized = JSON.stringify({ _req_id: reqId, ...payload, stream_events: true }) + "\n";
      return await new Promise((resolve, reject) => {
        let ended = false;
        let timer = null;
        const entry = {
          reqId,
          model: payload.model || "",
          accumulated: "",
          onDelta,
          finish(err, out) {
            if (ended) return;
            ended = true;
            clearTimeout(timer);
            slot.inFlight.delete(reqId);
            signal?.removeEventListener("abort", onAbort);
            if (err) reject(err);
            else resolve(out);
          },
        };
        const markAbandoned = () => {
          sendCancel(slot, reqId);
          slot.abandoned++;
          if (slot.inFlight.size === 0) destroySlot(slot);
          else if (slot.abandoned >= MAX_ABANDONED) slot.retiring = true;
        };
        const onAbort = () => {
          if (ended) return;
          ended = true;
          clearTimeout(timer);
          slot.inFlight.delete(reqId);
          markAbandoned();
          drain();
          reject(abortError());
        };
        slot.inFlight.set(reqId, entry);
        signal?.addEventListener("abort", onAbort, { once: true });
        timer = setTimeout(() => {
          if (ended) return;
          slot.inFlight.delete(reqId);
          markAbandoned();
          drain();
          entry.finish(null, {
            ok: false,
            http_status: 504,
            error_code: "timeout",
            error: "Web text worker timed out",
          });
        }, timeout);
        timer.unref?.();
        try {
          slot.child.stdin.write(serialized, "utf8");
        } catch {
          slot.inFlight.delete(reqId);
          destroySlot(slot);
          failAll(slot, {
            ok: false,
            http_status: 502,
            error_code: "worker_failed",
            error: "Failed to write to web text worker",
          });
          entry.finish(null, {
            ok: false,
            http_status: 502,
            error_code: "worker_failed",
            error: "Failed to write to web text worker",
          });
        }
      });
    } finally {
      release(slot);
    }
  }

  return {
    run,
    destroyAll() {
      for (const slot of [...slots]) {
        destroySlot(slot);
        failAll(slot, { ok: false, http_status: 502, error_code: "worker_failed", error: "Pool closed" });
      }
    },
    stats() {
      let inFlight = 0;
      for (const slot of slots) inFlight += slot.inFlight.size;
      return { liveCount, maxWorkers, maxConcurrencyPerWorker, totalCapacity: maxWorkers * maxConcurrencyPerWorker, inFlight };
    },
  };
}

let sharedWebTextPool = null;
function getWebTextPool() {
  if (!sharedWebTextPool) sharedWebTextPool = createWebTextWorkerPool();
  return sharedWebTextPool;
}

export async function runWebTextWorker(payload, {
  python = workerPython,
  signal,
  timeout = 180_000,
  workerPath = WEB_TEXT_WORKER,
  onDelta,
} = {}) {
  if (signal?.aborted) throw abortError();
  if (python === workerPython && workerPath === WEB_TEXT_WORKER) {
    return getWebTextPool().run(payload, { signal, timeout, onDelta });
  }
  const command = await python();
  const serialized = JSON.stringify({ ...payload, stream_events: true });

  return new Promise((resolve, reject) => {
    const child = spawn(command, [workerPath, "--stream"], {
      stdio: ["pipe", "pipe", "pipe"],
      shell: false,
      windowsHide: true,
      env: {
        ...process.env,
        PYTHONDONTWRITEBYTECODE: "1",
        PYTHONUNBUFFERED: "1",
        PYTHONIOENCODING: "utf-8",
        PYTHONUTF8: "1",
      },
    });

    let stdoutBuf = "";
    let stderr = "";
    let ended = false;
    let aborted = false;
    let finalResult = null;
    let errorResult = null;
    let accumulatedText = "";

    const cleanup = () => {
      clearTimeout(timer);
      if (signal && onAbort) {
        signal.removeEventListener("abort", onAbort);
      }
    };

    const finishErr = (err) => {
      if (ended) return;
      ended = true;
      cleanup();
      reject(err);
    };

    const finishOk = (value) => {
      if (ended) return;
      ended = true;
      cleanup();
      resolve(value);
    };

    const onAbort = () => {
      aborted = true;
      try { child.kill(); } catch {}
      finishErr(abortError());
    };

    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }

    const timer = setTimeout(() => {
      try { child.kill(); } catch {}
      finishOk({
        ok: false,
        http_status: 504,
        error_code: "timeout",
        error: "Web text worker timed out",
      });
    }, timeout);

    const processLine = (rawLine) => {
      const line = String(rawLine || "").trim();
      if (!line) return;
      let parsed;
      try {
        parsed = JSON.parse(line);
      } catch {
        return;
      }
      if (!parsed || typeof parsed !== "object") return;
      if (parsed.type === "delta" && typeof parsed.delta === "string" && parsed.delta) {
        accumulatedText += parsed.delta;
        try {
          onDelta?.(parsed.delta, parsed);
        } catch {}
        return;
      }
      if (parsed.type === "done" || parsed.ok === true) {
        finalResult = parsed;
        return;
      }
      if (parsed.type === "error" || parsed.ok === false) {
        errorResult = parsed;
      }
    };

    child.stdout.on("data", (chunk) => {
      stdoutBuf += chunk.toString("utf-8");
      let idx = stdoutBuf.indexOf("\n");
      while (idx !== -1) {
        const line = stdoutBuf.slice(0, idx);
        stdoutBuf = stdoutBuf.slice(idx + 1);
        processLine(line);
        idx = stdoutBuf.indexOf("\n");
      }
    });

    child.stderr.on("data", (chunk) => {
      if (stderr.length < MAX_STDERR_BYTES) {
        stderr += chunk.toString("utf-8").slice(0, MAX_STDERR_BYTES - stderr.length);
      }
    });

    child.on("error", (err) => {
      finishOk({
        ok: false,
        http_status: 502,
        error_code: "worker_spawn_failed",
        error: sanitizeStatsMessage(err.message) || "Failed to launch web text worker",
      });
    });

    child.on("close", (code) => {
      if (ended || aborted) return;
      if (stdoutBuf.trim()) {
        processLine(stdoutBuf);
        stdoutBuf = "";
      }
      if (errorResult) {
        finishOk(errorResult);
        return;
      }
      if (finalResult) {
        finishOk({
          ok: true,
          text: typeof finalResult.text === "string" ? finalResult.text : accumulatedText,
          conversation_id: finalResult.conversation_id || "",
          model: finalResult.model || payload.model || "",
        });
        return;
      }
      finishOk({
        ok: false,
        http_status: 502,
        error_code: "worker_failed",
        error: sanitizeStatsMessage(stderr) || `Web text worker exited with code ${code}`,
      });
    });

    child.stdin.on("error", () => {});
    child.stdin.end(serialized, "utf-8");
  });
}

export function buildResponsesPayload({
  responseId,
  messageId,
  createdAt,
  requestedModel,
  text,
  inputTokens,
}) {
  const outputText = String(text || "");
  const outputTokens = outputText ? Math.max(1, Math.ceil(outputText.length / 4)) : 0;
  return {
    id: responseId,
    object: "response",
    created_at: createdAt,
    status: "completed",
    model: requestedModel,
    output: [
      {
        id: messageId,
        type: "message",
        status: "completed",
        role: "assistant",
        content: [
          {
            type: "output_text",
            text: outputText,
            annotations: [],
          },
        ],
      },
    ],
    output_text: outputText,
    usage: {
      input_tokens: inputTokens,
      input_tokens_details: { cached_tokens: 0 },
      output_tokens: outputTokens,
      output_tokens_details: { reasoning_tokens: 0 },
      total_tokens: inputTokens + outputTokens,
    },
  };
}

function errorResponse(status, message, code = "upstream_error", retryAfter = null) {
  const headers = { "content-type": "application/json" };
  if (Number.isFinite(Number(retryAfter)) && Number(retryAfter) > 0) {
    headers["retry-after"] = String(Math.ceil(Number(retryAfter)));
  }
  return new Response(
    JSON.stringify({
      error: {
        message: String(message || "Upstream request failed"),
        type: status === 400 ? "invalid_request_error" : "api_error",
        code,
      },
    }),
    { status, headers },
  );
}

function encodeSseFrame(eventName, payload) {
  return `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
}

export async function executeWebTextGeneration(rawBody, accounts, {
  signal,
  worker = runWebTextWorker,
  proxy = "",
  resolveProxy = null,
  reauthenticate = null,
  failover = false,
} = {}) {
  let reqSpec;
  try {
    reqSpec = extractWebTextRequest(rawBody);
  } catch (err) {
    if (err instanceof WebTextHttpError) {
      return errorResponse(err.status, err.message, err.code);
    }
    return errorResponse(400, "Invalid Responses request JSON", "invalid_request");
  }

  const list = Array.isArray(accounts) ? accounts.filter(Boolean) : [];
  if (!list.length) {
    return errorResponse(
      503,
      "GPT号池 没有可用账号，请先批量导入账号。",
      "pool_empty",
    );
  }

  const maxCandidates = failover ? Math.min(list.length, 6) : 1;

  const attemptSingleAccount = (account, accountProxy) => new Promise((resolveOutcome) => {
    if (signal?.aborted) {
      resolveOutcome({ kind: "abort" });
      return;
    }

    const attemptAbort = new AbortController();
    const onCallerAbort = () => attemptAbort.abort();
    if (signal) {
      signal.addEventListener("abort", onCallerAbort, { once: true });
    }

    const responseId = `resp_${crypto.randomUUID().replace(/-/g, "")}`;
    const messageId = `msg_${crypto.randomUUID().replace(/-/g, "")}`;
    const createdAt = Math.floor(Date.now() / 1000);

    let streamStarted = false;
    let streamClosed = false;
    let sseController = null;
    let seq = 0;
    let streamedText = "";
    const encoder = new TextEncoder();

    const cleanupSignal = () => {
      if (signal) signal.removeEventListener("abort", onCallerAbort);
    };

    const pushSse = (eventName, payload) => {
      if (!sseController || streamClosed) return;
      try {
        sseController.enqueue(encoder.encode(encodeSseFrame(eventName, payload)));
      } catch {}
    };

    const closeSse = () => {
      if (streamClosed) return;
      streamClosed = true;
      cleanupSignal();
      if (sseController) {
        try { sseController.close(); } catch {}
      }
    };

    const ensureStreamResponse = () => {
      if (streamStarted || !reqSpec.stream) return;
      streamStarted = true;

      const stream = new ReadableStream({
        start(controller) {
          sseController = controller;
          const inProgressResponse = {
            id: responseId,
            object: "response",
            created_at: createdAt,
            status: "in_progress",
            model: reqSpec.requestedModel,
            output: [],
          };
          pushSse("response.created", {
            type: "response.created",
            sequence_number: seq++,
            response: inProgressResponse,
          });
          pushSse("response.in_progress", {
            type: "response.in_progress",
            sequence_number: seq++,
            response: inProgressResponse,
          });
          pushSse("response.output_item.added", {
            type: "response.output_item.added",
            sequence_number: seq++,
            output_index: 0,
            item: {
              id: messageId,
              type: "message",
              status: "in_progress",
              role: "assistant",
              content: [],
            },
          });
          pushSse("response.content_part.added", {
            type: "response.content_part.added",
            sequence_number: seq++,
            item_id: messageId,
            output_index: 0,
            content_index: 0,
            part: { type: "output_text", text: "", annotations: [] },
          });
        },
        cancel() {
          streamClosed = true;
          attemptAbort.abort();
          cleanupSignal();
        },
      });

      resolveOutcome({
        kind: "response",
        response: new Response(stream, {
          status: 200,
          headers: {
            "content-type": "text/event-stream; charset=utf-8",
            "cache-control": "no-cache, no-transform",
            "x-accel-buffering": "no",
          },
        }),
      });
    };

    const observe = beginObservation(accountCapabilities(account).evidence.webText);
    const workerPromise = worker(
      {
        access_token: account.accessToken,
        model: reqSpec.model,
        messages: reqSpec.messages,
        thinking_effort: reqSpec.thinkingEffort,
        proxy: accountProxy,
      },
      {
        signal: attemptAbort.signal,
        onDelta(delta) {
          if (!delta || streamClosed) return;
          streamedText += delta;
          if (!reqSpec.stream) return;
          ensureStreamResponse();
          pushSse("response.output_text.delta", {
            type: "response.output_text.delta",
            sequence_number: seq++,
            item_id: messageId,
            output_index: 0,
            content_index: 0,
            delta,
          });
        },
      },
    );

    workerPromise.then(
      (res) => {
        if (attemptAbort.signal.aborted && !streamStarted) {
          cleanupSignal();
          resolveOutcome({ kind: "abort" });
          return;
        }

        if (res?.ok) {
          const finalText = typeof res.text === "string" ? res.text : streamedText;
          if (finalText.trim() && WEB_TEXT_MODEL_SPECS.some(({ id }) => id === reqSpec.model)) {
            observe(200, { [reqSpec.model]: true });
          }
          if (!reqSpec.stream) {
            cleanupSignal();
            const jsonBody = buildResponsesPayload({
              responseId,
              messageId,
              createdAt,
              requestedModel: reqSpec.requestedModel,
              text: finalText,
              inputTokens: reqSpec.estimatedInputTokens,
            });
            resolveOutcome({
              kind: "response",
              response: new Response(JSON.stringify(jsonBody), {
                status: 200,
                headers: { "content-type": "application/json" },
              }),
            });
            return;
          }

          ensureStreamResponse();
          if (finalText.length > streamedText.length && finalText.startsWith(streamedText)) {
            const remainder = finalText.slice(streamedText.length);
            if (remainder) {
              pushSse("response.output_text.delta", {
                type: "response.output_text.delta",
                sequence_number: seq++,
                item_id: messageId,
                output_index: 0,
                content_index: 0,
                delta: remainder,
              });
            }
          }

          const completedResponse = buildResponsesPayload({
            responseId,
            messageId,
            createdAt,
            requestedModel: reqSpec.requestedModel,
            text: finalText,
            inputTokens: reqSpec.estimatedInputTokens,
          });

          pushSse("response.output_text.done", {
            type: "response.output_text.done",
            sequence_number: seq++,
            item_id: messageId,
            output_index: 0,
            content_index: 0,
            text: finalText,
          });
          pushSse("response.content_part.done", {
            type: "response.content_part.done",
            sequence_number: seq++,
            item_id: messageId,
            output_index: 0,
            content_index: 0,
            part: { type: "output_text", text: finalText, annotations: [] },
          });
          pushSse("response.output_item.done", {
            type: "response.output_item.done",
            sequence_number: seq++,
            output_index: 0,
            item: completedResponse.output[0],
          });
          pushSse("response.completed", {
            type: "response.completed",
            sequence_number: seq++,
            response: completedResponse,
          });
          closeSse();
          return;
        }

        const errStatus = Number(res?.http_status || 502);
        const errMsg = sanitizeStatsMessage(res?.error) || "Upstream text generation failed";
        observe(errStatus);
        const errCode = String(res?.error_code || "upstream_error");

        if (streamStarted) {
          pushSse("error", {
            type: "error",
            error: {
              message: errMsg,
              code: errCode,
              type: "api_error",
            },
          });
          closeSse();
          return;
        }

        cleanupSignal();
        resolveOutcome({
          kind: "retryable_or_fatal",
          result: {
            http_status: errStatus,
            error: errMsg,
            error_code: errCode,
            token_invalid: Boolean(res?.token_invalid || errStatus === 401),
            retry_after: res?.retry_after ?? null,
          },
        });
      },
      (err) => {
        cleanupSignal();
        if (err?.name === "AbortError") {
          if (streamStarted) {
            closeSse();
            return;
          }
          resolveOutcome({ kind: "abort" });
          return;
        }
        const errMsg = sanitizeStatsMessage(err?.message) || "Web text worker error";
        if (streamStarted) {
          pushSse("error", {
            type: "error",
            error: {
              message: errMsg,
              code: "worker_error",
              type: "api_error",
            },
          });
          closeSse();
          return;
        }
        resolveOutcome({
          kind: "retryable_or_fatal",
          result: {
            http_status: Number(err?.status || 502),
            error: errMsg,
            error_code: String(err?.code || "worker_error"),
            token_invalid: Number(err?.status) === 401,
            retry_after: err?.retryAfter ?? null,
          },
        });
      },
    );
  });

  let lastFailure = null;
  for (let idx = 0; idx < maxCandidates; idx++) {
    if (signal?.aborted) throw abortError();
    let account = list[idx];
    const accountProxy = typeof resolveProxy === "function" ? (resolveProxy(account) || "") : (proxy || "");
    const until = getSlotCooldownUntil(account.email);
    if (until > Date.now()) {
      lastFailure = {
        status: 429,
        message: "当前账号正在冷却。",
        code: "rate_limit_exceeded",
        retryAfter: (until - Date.now()) / 1000,
      };
      if (failover) continue;
      return errorResponse(429, lastFailure.message, lastFailure.code, lastFailure.retryAfter);
    }

    if (accessTokenState(account.accessToken).state !== "unexpired_unverified") {
      if (failover && typeof reauthenticate === "function") {
        try {
          account = await reauthenticate(account, { proxy: accountProxy });
        } catch {
          lastFailure = { status: 401, message: "请重新授权当前账号。", code: "unauthorized", retryAfter: null };
          continue;
        }
      } else {
        lastFailure = { status: 401, message: "请重新授权当前账号。", code: "unauthorized", retryAfter: null };
        if (failover) continue;
        return errorResponse(401, lastFailure.message, lastFailure.code);
      }
    }

    let outcome = await attemptSingleAccount(account, accountProxy);
    if (outcome.kind === "abort") throw abortError();
    if (outcome.kind === "response") return outcome.response;

    let result = outcome.result;
    let status = Number(result.http_status) || 502;

    // On 401 in failover mode, attempt one reauth on this account before hopping to the next.
    if (failover && status === 401 && typeof reauthenticate === "function") {
      try {
        const renewed = await reauthenticate(account, { proxy: accountProxy });
        if (renewed?.accessToken) {
          outcome = await attemptSingleAccount(renewed, accountProxy);
          if (outcome.kind === "abort") throw abortError();
          if (outcome.kind === "response") return outcome.response;
          result = outcome.result;
          status = Number(result.http_status) || 502;
        }
      } catch {}
    }

    if (status === 429) setSlotCooldown(account.email, result.retry_after);
    lastFailure = {
      status,
      message: result.error,
      code: result.error_code,
      retryAfter: result.retry_after,
    };
    if (!failover || status === 400 || result.error_code === "content_policy_violation") {
      return errorResponse(status, result.error, result.error_code, result.retry_after);
    }
  }

  return errorResponse(
    lastFailure?.status || 503,
    lastFailure?.message || "Upstream text generation failed",
    lastFailure?.code || "upstream_error",
    lastFailure?.retryAfter ?? null,
  );
}
