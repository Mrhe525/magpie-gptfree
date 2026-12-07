/**
 * ChatGPT Web `picture_v2` image generation & editing adapter for Magpie GPTFree.
 *
 * Exposes `gpt-image-2` under Magpie's `@ai-sdk/openai-compatible` plugin model schema
 * (required by host.js / draw.go / TestModels) while keeping Codex text models on
 * `@ai-sdk/openai` (/responses). Dispatches isolated Python worker processes using
 * pooled ChatGPT access tokens with 401 reauthentication and multi-account failover.
 */
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { accountCapabilities, beginObservation } from "./pool-capabilities.mjs";
import { accessTokenState } from "./credentials.mjs";
import { workerPython } from "./dsh-http-auth.mjs";
import { taskAccountBinding } from "./task-binding.mjs";
import { registeredClient, matchesRegistration } from "./oauth-registration.mjs";
import { createWorkerFrames, isReceipt } from "./worker-frames.mjs";

const PYDIR = join(dirname(fileURLToPath(import.meta.url)), "../python");
export const IMAGE_WORKER = join(PYDIR, "image_worker.py");
export const IMAGE_MODEL_ID = "gpt-image-2";

/**
 * Image models supported through the ChatGPT Web `picture_v2` pipeline.
 * The 2.6 family is the newer generation also used for animated GIF output,
 * mirroring https://github.com/yang0/chatgpt2api-dsh.
 */
export const IMAGE_MODEL_IDS = Object.freeze([
  "gpt-image-2",
  "gpt-image-2.6",
  "gpt-image-2.6-flare",
  "gpt-image-2.6-sunburst",
]);

const IMAGE_MODEL_NAMES = {
  "gpt-image-2": "GPT Image 2",
  "gpt-image-2.6": "GPT Image 2.6（网页自动选择）",
  "gpt-image-2.6-flare": "GPT Image 2.6 Flare（网页自动选择）",
  "gpt-image-2.6-sunburst": "GPT Image 2.6 Sunburst（网页自动选择）",
};

const GIF_CAPABLE_MODELS = new Set([
  "gpt-image-2.6",
  "gpt-image-2.6-flare",
  "gpt-image-2.6-sunburst",
]);

const MAX_STDOUT_BYTES = 64 * 1024 * 1024;
const MAX_INPUT_FILES = 10;
const MAX_INPUT_FILE_BYTES = 10 * 1024 * 1024;
const ALLOWED_FORMATS = new Set(["", "auto", "png", "webp", "jpeg", "jpg", "gif"]);

/**
 * 400 codes that describe the request itself rather than one account's ability
 * to serve it.
 */

/**
 * Belt-and-braces for the Free-plan image cap. The python worker already maps
 * it to 429, but if an older/other worker still surfaces it as a 400 body we
 * must not let it masquerade as a content-policy rejection (which the pool
 * treats as fatal) nor keep hitting the same dead account.
 */
const QUOTA_EXHAUSTED_RE =
  /图像生成请求上限|图像生成上限|图片生成请求上限|已达到\s*free\s*套餐|额度(?:已)?(?:用完|耗尽)|image generation limit|reached your image/i;
const RESET_AFTER_RE = /(\d+)\s*(天|小时|分钟|秒)\s*后重置/;
const RESET_UNIT_SECONDS = { 天: 86400, 小时: 3600, 分钟: 60, 秒: 1 };

function looksLikeQuotaExhausted(message) {
  return QUOTA_EXHAUSTED_RE.test(String(message || ""));
}

function parseResetAfterSeconds(message) {
  const match = RESET_AFTER_RE.exec(String(message || ""));
  if (!match) return null;
  const seconds = Number(match[1]) * (RESET_UNIT_SECONDS[match[2]] || 0);
  return seconds > 0 ? seconds : null;
}

export class ImageHttpError extends Error {
  constructor(status, message, code = "") {
    super(message);
    this.name = "ImageHttpError";
    this.status = status;
    this.code = code;
  }
}

function abortError(message = "Image generation aborted") {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

export function normalizeImageModelId(modelId) {
  const raw = String(modelId || "").trim();
  if (!raw) return IMAGE_MODEL_ID;
  const lower = raw.toLowerCase();
  const hit = IMAGE_MODEL_IDS.find((id) => id === lower);
  if (hit) return hit;
  // Accept plan-prefixed aliases such as `plus-gpt-image-2.6`.
  const suffix = IMAGE_MODEL_IDS.find((id) => lower.endsWith("-" + id));
  return suffix || "";
}

export function isImageModelId(modelId) {
  // An explicitly empty model is not an image model (it defaults to a text model
  // request in the caller); only real ids or plan-prefixed aliases match.
  if (!String(modelId || "").trim()) return false;
  return normalizeImageModelId(modelId) !== "";
}

export function supportsGifOutput(modelId) {
  return GIF_CAPABLE_MODELS.has(normalizeImageModelId(modelId));
}

export function buildImageModelCatalog(baseURL = "https://chatgpt.com/backend-api/codex") {
  const catalog = {};
  for (const id of IMAGE_MODEL_IDS) {
    const gif = GIF_CAPABLE_MODELS.has(id);
    catalog[id] = {
      id,
      name: IMAGE_MODEL_NAMES[id],
      api: {
        id,
        url: baseURL,
        npm: "@ai-sdk/openai-compatible",
      },
      provider: {
        npm: "@ai-sdk/openai-compatible",
      },
      attachment: true,
      tool_call: false,
      temperature: false,
      free: true,
      cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
      limit: { context: 32000, output: 4096 },
      capabilities: {
        temperature: false,
        reasoning: false,
        attachment: true,
        toolcall: false,
        input: { text: true, image: true, audio: false, video: false, pdf: false },
        output: { text: false, image: true, audio: false, video: false, pdf: false },
        ...(gif ? { animated: true } : {}),
      },
    };
  }
  return catalog;
}

function headerValue(headers, targetName) {
  if (!headers) return "";
  const needle = targetName.toLowerCase();
  if (typeof headers.get === "function") {
    return String(headers.get(targetName) || headers.get(needle) || "").trim();
  }
  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (Array.isArray(pair) && String(pair[0] || "").toLowerCase() === needle) {
        return String(pair[1] || "").trim();
      }
    }
    return "";
  }
  if (typeof headers === "object") {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === needle) return String(v || "").trim();
    }
  }
  return "";
}

function parseN(raw) {
  if (raw === undefined || raw === null || raw === "") return 1;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 4) {
    throw new ImageHttpError(400, "n must be an integer between 1 and 4", "invalid_request");
  }
  return n;
}

function normalizeOutputFormat(raw) {
  const fmt = String(raw || "").trim().toLowerCase();
  if (!ALLOWED_FORMATS.has(fmt)) {
    throw new ImageHttpError(400, "Unsupported image output_format", "invalid_request");
  }
  return fmt;
}

function parseFrameCount(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return undefined;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 2 || n > 120) {
    throw new ImageHttpError(400, "frame_count must be an integer between 2 and 120", "invalid_request");
  }
  return n;
}

function parseFrameDuration(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return undefined;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 20 || n > 5000) {
    throw new ImageHttpError(400, "frame_duration_ms must be between 20 and 5000", "invalid_request");
  }
  return Math.trunc(n);
}

async function extractFormBlobs(form, keys) {
  const items = [];
  for (const key of keys) {
    for (const entry of form.getAll(key)) {
      if (!entry) continue;
      if (typeof entry !== "string" && typeof entry.arrayBuffer === "function") {
        const size = Number(entry.size || 0);
        if (size <= 0) {
          throw new ImageHttpError(400, `Uploaded file in "${key}" is empty`, "invalid_image");
        }
        if (size > MAX_INPUT_FILE_BYTES) {
          throw new ImageHttpError(400, `Uploaded file in "${key}" exceeds 10MB limit`, "invalid_image");
        }
        const buf = Buffer.from(await entry.arrayBuffer());
        if (!buf.length) {
          throw new ImageHttpError(400, `Uploaded file in "${key}" is empty`, "invalid_image");
        }
        items.push({
          b64: buf.toString("base64"),
          mime_type: String(entry.type || "").trim().toLowerCase(),
          filename: String(entry.name || "image.png").trim() || "image.png",
        });
      }
    }
  }
  return items;
}

function decodeJsonImageItem(entry, index) {
  let raw = "";
  let filename = `image_${index}.png`;
  let mimeType = "";
  if (typeof entry === "string") {
    raw = entry.trim();
  } else if (entry && typeof entry === "object") {
    filename = String(entry.filename || entry.file_name || filename).trim() || filename;
    mimeType = String(entry.mime_type || entry.mimeType || "").trim().toLowerCase();
    const candidate = entry.b64_json || entry.base64 || entry.image_url || entry.url;
    if (candidate && typeof candidate === "object") {
      raw = String(candidate.url || candidate.image_url || "").trim();
      mimeType = mimeType || String(candidate.mime_type || candidate.mimeType || "").trim().toLowerCase();
    } else if (typeof candidate === "string") {
      raw = candidate.trim();
    }
  } else {
    throw new ImageHttpError(400, "image entry must be a base64 string or object", "invalid_image");
  }

  if (!raw) throw new ImageHttpError(400, "image entry must include image data", "invalid_image");
  if (/^https?:\/\//i.test(raw)) {
    throw new ImageHttpError(400, "Remote image URLs are not supported; supply base64 or multipart file", "invalid_image");
  }

  const dataUrl = /^data:([^;]+);base64,([\s\S]*)$/i.exec(raw);
  let b64 = raw;
  if (dataUrl) {
    mimeType = mimeType || dataUrl[1].trim().toLowerCase();
    b64 = dataUrl[2].trim();
  }
  if (!b64) throw new ImageHttpError(400, "image file is empty", "invalid_image");

  let decoded;
  try {
    decoded = Buffer.from(b64, "base64");
  } catch {
    throw new ImageHttpError(400, "Invalid base64 image payload", "invalid_image");
  }
  if (!decoded.length) throw new ImageHttpError(400, "image file is empty", "invalid_image");
  if (decoded.length > MAX_INPUT_FILE_BYTES) {
    throw new ImageHttpError(400, "image file exceeds 10MB limit", "invalid_image");
  }
  return { b64: decoded.toString("base64"), mime_type: mimeType, filename };
}

function normalizeJsonImageList(rawValue, fieldName) {
  if (rawValue === undefined || rawValue === null) return [];
  const list = Array.isArray(rawValue) ? rawValue : [rawValue];
  if (list.length > MAX_INPUT_FILES) {
    throw new ImageHttpError(400, `${fieldName} supports at most ${MAX_INPUT_FILES} files`, "invalid_request");
  }
  return list.map((item, idx) => decodeJsonImageItem(item, idx + 1));
}

function parseJsonBody(rawBody) {
  if (rawBody && typeof rawBody === "object" && !(rawBody instanceof Uint8Array) && !ArrayBuffer.isView(rawBody) && !(rawBody instanceof ArrayBuffer)) {
    return rawBody;
  }
  const text = rawBody instanceof Uint8Array ? Buffer.from(rawBody).toString("utf8") :
    rawBody instanceof ArrayBuffer ? Buffer.from(rawBody).toString("utf8") :
    String(rawBody || "");
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ImageHttpError(400, "Invalid JSON image request body", "invalid_request");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ImageHttpError(400, "Image request body must be a JSON object", "invalid_request");
  }
  return parsed;
}

export async function parseImageRequest(pathname, rawBody, headers) {
  const isEdit = pathname.endsWith("/images/edits");
  const contentType = headerValue(headers, "content-type");

  if (isEdit && (rawBody instanceof FormData || /^multipart\/form-data\b/i.test(contentType))) {
    let form;
    if (rawBody instanceof FormData) {
      form = rawBody;
    } else {
      try {
        form = await new Response(rawBody, { headers: { "content-type": contentType } }).formData();
      } catch {
        throw new ImageHttpError(400, "Cannot parse multipart/form-data image edit request", "invalid_request");
      }
    }
    const textField = (k) => {
      const v = form.get(k);
      return typeof v === "string" ? v.trim() : "";
    };
    const prompt = textField("prompt");
    if (!prompt) throw new ImageHttpError(400, "prompt is required", "invalid_request");
    const requestedModel = textField("model");
    const model = normalizeImageModelId(requestedModel);
    if (!model) {
      throw new ImageHttpError(400, `Unsupported image model: ${requestedModel}`, "model_not_found");
    }
    const outputFormat = normalizeOutputFormat(textField("output_format"));
    if (outputFormat === "gif" && !supportsGifOutput(model)) {
      throw new ImageHttpError(400, "GIF 动图需要 gpt-image-2.6 系列模型", "invalid_request");
    }
    const images = await extractFormBlobs(form, ["image", "image[]"]);
    const markupImages = await extractFormBlobs(form, ["markup", "markup[]"]);
    const masks = await extractFormBlobs(form, ["mask", "mask[]"]);
    const combinedImages = [...images, ...markupImages];
    if (!combinedImages.length) {
      throw new ImageHttpError(400, "image file is required", "invalid_image");
    }
    if (combinedImages.length > MAX_INPUT_FILES) {
      throw new ImageHttpError(400, `images supports at most ${MAX_INPUT_FILES} files`, "invalid_request");
    }
    if (masks.length > MAX_INPUT_FILES) {
      throw new ImageHttpError(400, `masks supports at most ${MAX_INPUT_FILES} files`, "invalid_request");
    }
    return {
      model,
      prompt,
      n: parseN(textField("n")),
      size: textField("size"),
      quality: textField("quality") || "auto",
      background: textField("background") || "auto",
      output_format: outputFormat,
      frame_count: parseFrameCount(textField("frame_count")),
      frame_duration_ms: parseFrameDuration(textField("frame_duration_ms")),
      images: combinedImages,
      masks,
    };
  }

  const b = parseJsonBody(rawBody);
  const prompt = String(b.prompt || "").trim();
  if (!prompt) throw new ImageHttpError(400, "prompt is required", "invalid_request");
  const requestedModel = String(b.model || IMAGE_MODEL_ID).trim();
  const model = normalizeImageModelId(requestedModel);
  if (!model) {
    throw new ImageHttpError(400, `Unsupported image model: ${requestedModel}`, "model_not_found");
  }
  const outputFormat = normalizeOutputFormat(b.output_format);
  if (outputFormat === "gif" && !supportsGifOutput(model)) {
    throw new ImageHttpError(400, "GIF 动图需要 gpt-image-2.6 系列模型", "invalid_request");
  }

  let images = [];
  let masks = [];
  if (isEdit) {
    images = normalizeJsonImageList(b.images !== undefined ? b.images : b.image, "images");
    const markupImages = normalizeJsonImageList(b.markup, "markup");
    images = [...images, ...markupImages];
    if (!images.length) {
      throw new ImageHttpError(400, "image is required for edits", "invalid_image");
    }
    if (images.length > MAX_INPUT_FILES) {
      throw new ImageHttpError(400, `images supports at most ${MAX_INPUT_FILES} files`, "invalid_request");
    }
    masks = normalizeJsonImageList(b.masks !== undefined ? b.masks : b.mask, "mask");
  }

  return {
    model,
    prompt,
    n: parseN(b.n),
    size: String(b.size || "").trim(),
    quality: String(b.quality || "auto").trim() || "auto",
    background: String(b.background || "auto").trim() || "auto",
    output_format: outputFormat,
    frame_count: parseFrameCount(b.frame_count),
    frame_duration_ms: parseFrameDuration(b.frame_duration_ms),
    images,
    masks,
  };
}

export async function runWebImageWorkerSpawn(payload, {
  python = workerPython,
  signal, onProgress,
  timeout = 240_000,
  workerPath = IMAGE_WORKER,
} = {}) {
  if (signal?.aborted) throw abortError();
  const command = await python();
  const serialized = JSON.stringify(payload);

  return new Promise((resolve, reject) => {
    const child = spawn(command, [workerPath], {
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

    let result;
    let ended = false;
    let aborted = false;

    const cleanup = () => {
      clearTimeout(timer);
      if (signal && onAbort) {
        signal.removeEventListener("abort", onAbort);
      }
    };

    const finish = (err, output) => {
      if (ended) return;
      ended = true;
      cleanup();
      if (err) reject(err);
      else resolve(output);
    };

    const onAbort = () => {
      aborted = true;
      try { child.kill(); } catch {}
      finish(abortError());
    };

    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }

    const timer = setTimeout(() => {
      try { child.kill(); } catch {}
      finish(null, {
        ok: false,
        http_status: 504,
        error_code: "worker_timeout",
        error: "Image generation worker timed out",
      });
    }, timeout);
    timer.unref?.();

    child.once("error", () => {
      finish(null, {
        ok: false,
        http_status: 502,
        error_code: "worker_start_failed",
        error: "Python image worker could not start",
      });
    });

    const frames = createWorkerFrames({
      maxBytes: MAX_STDOUT_BYTES,
      onProgress: (event) => onProgress?.(event),
      onResult: (value) => { result = value; },
      onError: (code) => {
        child.kill();
        finish(null, { ok: false, http_status: 502, error_code: code });
      },
    });
    child.stdout.on("data", frames.push);
    child.stderr.resume();

    child.once("close", (code) => {
      if (ended) return;
      if (aborted) {
        finish(abortError());
        return;
      }
      frames.end();
      if (result) { finish(null, result); return; }
      finish(null, {
        ok: false,
        http_status: 502,
        error_code: code === 0 ? "invalid_worker_output" : "worker_crashed",
        error: "Image generation worker did not return valid JSON",
      });
    });

    child.stdin.on("error", () => {});
    try {
      if (signal?.aborted) return onAbort();
      onProgress?.({ phase: "started" });
      child.stdin.end(serialized);
    } catch { onAbort(); }
  });
}

const DEFAULT_MAX_POOL_WORKERS = 4;
const DEFAULT_CONCURRENCY_PER_WORKER = 8;
const WORKER_IDLE_TTL_MS = 120_000;
const MAX_JOBS_PER_WORKER = 200;

function resolveMaxPoolWorkers() {
  const raw = Number(process.env.MAGPIE_GPTFREE_MAX_WORKERS || DEFAULT_MAX_POOL_WORKERS);
  if (!Number.isFinite(raw) || raw < 1) return DEFAULT_MAX_POOL_WORKERS;
  return Math.max(1, Math.min(32, Math.trunc(raw)));
}

function resolveConcurrencyPerWorker(workerPath) {
  if (workerPath !== IMAGE_WORKER) return 1;
  const raw = Number(process.env.MAGPIE_GPTFREE_CONCURRENCY_PER_WORKER || DEFAULT_CONCURRENCY_PER_WORKER);
  if (!Number.isFinite(raw) || raw < 1) return DEFAULT_CONCURRENCY_PER_WORKER;
  return Math.max(1, Math.min(16, Math.trunc(raw)));
}

export function createPythonWorkerPool({
  python = workerPython,
  workerPath = IMAGE_WORKER,
  maxWorkers = resolveMaxPoolWorkers(),
  maxConcurrencyPerWorker = resolveConcurrencyPerWorker(workerPath),
  idleTtlMs = WORKER_IDLE_TTL_MS,
  maxJobsPerWorker = MAX_JOBS_PER_WORKER,
} = {}) {
  if (!Number.isSafeInteger(maxWorkers) || maxWorkers < 1) throw new RangeError("Invalid worker count");
  if (!Number.isSafeInteger(maxConcurrencyPerWorker) || maxConcurrencyPerWorker < 1) {
    throw new RangeError("Invalid concurrency per worker");
  }
  const multiplex = maxConcurrencyPerWorker > 1;
  const totalCapacity = maxWorkers * maxConcurrencyPerWorker;
  const slots = new Set();
  const queues = { foreground: new Set(), manual: new Set(), sweep: new Set() };
  const active = { foreground: 0, manual: 0, sweep: 0 };
  let maxSweepWaitMs = 0;
  let liveCount = 0;
  let reqSeq = 0;

  function setIdleRef(slot, isIdle) {
    try {
      if (isIdle) {
        slot.child.unref?.();
        slot.child.stdin?.unref?.();
        slot.child.stdout?.unref?.();
        slot.child.stderr?.unref?.();
      } else {
        slot.child.ref?.();
        slot.child.stdin?.ref?.();
        slot.child.stdout?.ref?.();
        slot.child.stderr?.ref?.();
      }
    } catch {}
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
      if (slot.inFlight.size === 0 && slot.reserved === 0) destroySlot(slot);
    }, idleTtlMs);
    slot.idleTimer.unref?.();
  }

  function slotLoad(slot) {
    return slot.inFlight.size + slot.reserved;
  }

  function pickAvailableSlot() {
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

  function totalActiveJobs() {
    return active.foreground + active.manual + active.sweep;
  }

  function drainWaiters() {
    while (totalActiveJobs() < totalCapacity) {
      const existing = pickAvailableSlot();
      const canSpawn = (!existing || (multiplex && slotLoad(existing) > 0)) && liveCount < maxWorkers;
      if (!existing && !canSpawn) break;
      let source = "foreground";
      if (!queues.foreground.size) {
        if (active.manual + active.sweep >= Math.max(1, totalCapacity - 1)) break;
        if (queues.manual.size) source = "manual";
        else if (queues.sweep.size && !active.sweep) source = "sweep";
        else break;
      }
      const queue = queues[source];
      const next = queue.values().next().value;
      queue.delete(next);
      next.detach();
      active[source]++;
      if (source === "sweep") {
        maxSweepWaitMs = Math.max(maxSweepWaitMs, Math.round(performance.now() - next.queuedAt));
      }
      // Prefer reusing an idle process first; under concurrent bursts spawn up to maxWorkers,
      // then multiplex up to maxConcurrencyPerWorker per live process (e.g. 4 procs x 8 = 32 slots).
      if (existing && (slotLoad(existing) === 0 || !canSpawn)) {
        clearTimeout(existing.idleTimer);
        setIdleRef(existing, false);
        existing.reserved++;
        next.resolve(existing);
      } else {
        spawnSlot().then((slot) => {
          slot.reserved++;
          next.resolve(slot);
          drainWaiters();
        }, (err) => {
          liveCount = Math.max(0, liveCount - 1);
          active[source]--;
          next.reject(err);
          drainWaiters();
        });
      }
    }
  }

  function failAllInFlight(slot, payload) {
    const entries = [...slot.inFlight.values()];
    slot.inFlight.clear();
    for (const entry of entries) {
      entry.finish(null, payload);
    }
  }

  async function spawnSlot() {
    liveCount++;
    const command = await python();
    const args = multiplex
      ? [workerPath, "--serve-stdio", "--multiplex", `--threads=${Math.min(16, maxConcurrencyPerWorker + 2)}`]
      : [workerPath, "--serve-stdio"];
    const child = spawn(command, args, {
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
    };
    slots.add(slot);

    const resolveEntry = (reqId) => {
      if (reqId && slot.inFlight.has(reqId)) return slot.inFlight.get(reqId);
      if (!multiplex && slot.inFlight.size === 1) return slot.inFlight.values().next().value;
      return null;
    };

    const frames = createWorkerFrames({
      maxBytes: MAX_STDOUT_BYTES,
      onProgress: (event, reqId) => resolveEntry(reqId)?.onProgress?.(event),
      onResult: (result, reqId) => {
        const entry = resolveEntry(reqId);
        if (!entry) return;
        slot.inFlight.delete(entry.reqId);
        entry.finish(null, result);
      },
      onError: (code) => {
        destroySlot(slot);
        failAllInFlight(slot, { ok: false, http_status: 502, error_code: code });
        drainWaiters();
      },
    });
    child.stdout.on("data", frames.push);

    child.stderr.on("data", () => {});
    child.stdin.on("error", () => {});
    child.once("error", () => {
      destroySlot(slot);
      failAllInFlight(slot, {
        ok: false,
        http_status: 502,
        error_code: "worker_start_failed",
        error: "Python image worker could not start",
      });
      drainWaiters();
    });
    child.once("close", (code) => {
      destroySlot(slot);
      failAllInFlight(slot, {
        ok: false,
        http_status: 502,
        error_code: code === 0 ? "invalid_worker_output" : "worker_crashed",
        error: "Image generation worker exited unexpectedly",
      });
      drainWaiters();
    });
    return slot;
  }

  function acquireSlot(signal, source) {
    const queue = queues[source];
    return new Promise((resolve, reject) => {
      const waiter = {
        resolve, reject,
        queuedAt: performance.now(),
        detach: () => signal?.removeEventListener("abort", onAbort),
      };
      const onAbort = () => {
        queue.delete(waiter);
        reject(abortError());
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      queue.add(waiter);
      drainWaiters();
    });
  }

  function releaseSlot(slot) {
    if (!slot || slot.dead) {
      drainWaiters();
      return;
    }
    if (slot.jobs >= maxJobsPerWorker) {
      slot.retiring = true;
      if (slotLoad(slot) === 0) destroySlot(slot);
      drainWaiters();
      return;
    }
    if (slotLoad(slot) === 0) {
      setIdleRef(slot, true);
      armIdleTimer(slot);
    }
    drainWaiters();
  }

  async function run(payload, { signal, timeout = 240_000, onProgress, source = "foreground" } = {}) {
    if (typeof source !== "string" || !Object.hasOwn(queues, source)) {
      throw new RangeError("Unknown worker request source");
    }
    if (signal?.aborted) throw abortError();
    const slot = await acquireSlot(signal, source);
    try {
      slot.reserved = Math.max(0, slot.reserved - 1);
      if (signal?.aborted) throw abortError();
      return await runOnSlot(slot, payload, signal, timeout, onProgress);
    } finally {
      active[source]--;
      releaseSlot(slot);
    }
  }

  const MAX_ABANDONED_PER_WORKER = 3;

  function sendCancel(slot, reqId) {
    if (!multiplex || !slot || slot.dead || !reqId) return;
    try {
      if (slot.child?.stdin?.writable) {
        slot.child.stdin.write(JSON.stringify({ _cancel_id: reqId }) + "\n", "utf8");
      }
    } catch {}
  }

  function runOnSlot(slot, payload, signal, timeout, onProgress) {
    slot.jobs++;
    const reqId = `r${++reqSeq}`;
    const wirePayload = multiplex ? { _req_id: reqId, ...payload } : payload;
    const serialized = JSON.stringify(wirePayload) + "\n";

    return new Promise((resolve, reject) => {
      let ended = false;
      let timer = null;
      const entry = {
        reqId,
        onProgress,
        finish(err, output) {
          if (ended) return;
          ended = true;
          clearTimeout(timer);
          slot.inFlight.delete(reqId);
          signal?.removeEventListener("abort", onAbort);
          if (err) reject(err);
          else resolve(output);
        },
      };

      const handleAbandoned = () => {
        sendCancel(slot, reqId);
        slot.abandoned++;
        if (!multiplex || slot.inFlight.size === 0) {
          destroySlot(slot);
        } else if (slot.abandoned >= MAX_ABANDONED_PER_WORKER) {
          slot.retiring = true;
        }
      };

      const onAbort = () => {
        if (ended) return;
        ended = true;
        clearTimeout(timer);
        slot.inFlight.delete(reqId);
        handleAbandoned();
        drainWaiters();
        reject(abortError());
      };

      slot.inFlight.set(reqId, entry);
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }
      timer = setTimeout(() => {
        if (ended) return;
        slot.inFlight.delete(reqId);
        handleAbandoned();
        drainWaiters();
        entry.finish(null, {
          ok: false,
          http_status: 504,
          error_code: "worker_timeout",
          error: "Image generation worker timed out",
        });
      }, timeout);
      timer.unref?.();

      try {
        onProgress?.({ phase: "started" });
        slot.child.stdin.write(serialized, "utf8");
      } catch {
        slot.inFlight.delete(reqId);
        destroySlot(slot);
        failAllInFlight(slot, {
          ok: false,
          http_status: 502,
          error_code: "worker_crashed",
          error: "Failed to write to Python image worker",
        });
        drainWaiters();
        entry.finish(null, {
          ok: false,
          http_status: 502,
          error_code: "worker_crashed",
          error: "Failed to write to Python image worker",
        });
      }
    });
  }

  return {
    run,
    destroyAll: () => {
      for (const s of [...slots]) destroySlot(s);
      slots.clear();
    },
    stats: () => {
      const waiting = Object.fromEntries(Object.entries(queues).map(([source, queue]) => [source, queue.size]));
      const oldest = queues.sweep.values().next().value;
      return {
        maxWorkers,
        maxConcurrencyPerWorker,
        totalCapacity,
        liveCount,
        inFlightCount: totalActiveJobs(),
        idleCount: [...slots].filter((s) => !s.dead && slotLoad(s) === 0).length,
        waitingCount: waiting.foreground + waiting.manual + waiting.sweep,
        waiting, active: { ...active }, maxSweepWaitMs,
        oldestSweepWaitMs: oldest ? Math.round(performance.now() - oldest.queuedAt) : 0,
        observedAtMs: Date.now(),
      };
    },
  };
}

let sharedWorkerPool = null;
function getSharedWorkerPool() {
  if (!sharedWorkerPool) {
    sharedWorkerPool = createPythonWorkerPool();
  }
  return sharedWorkerPool;
}

export function getWorkerSchedulerStats() {
  return sharedWorkerPool?.stats() ?? null;
}

export async function runWebImageWorker(payload, {
  python = workerPython,
  source = "foreground",
  signal, onProgress,
  timeout = 240_000,
  workerPath = IMAGE_WORKER,
} = {}) {
  const usePool = process.env.MAGPIE_GPTFREE_WORKER_POOL !== "0" &&
    python === workerPython &&
    workerPath === IMAGE_WORKER;
  if (usePool) {
    return getSharedWorkerPool().run(payload, { signal, timeout, source, onProgress });
  }
  return runWebImageWorkerSpawn(payload, { python, signal, timeout, workerPath, onProgress });
}

function estimateUsage(request, dataItems) {
  const promptTokens = Math.max(1, Math.ceil(String(request.prompt || "").length / 4));
  const imageInputTokens = (request.images?.length || 0) * 512;
  const outputTokens = Math.max(1, dataItems.length) * 1024;
  return {
    input_tokens: promptTokens + imageInputTokens,
    output_tokens: outputTokens,
  };
}

export async function checkWebImageQuota({
  source = "manual",
  accessToken,
  proxy = "",
  timezoneOffsetMin = -480,
  signal,
  runWorker = runWebImageWorker,
} = {}) {
  if (!accessToken || typeof accessToken !== "string") {
    return {
      ok: false,
      http_status: 401,
      error_code: "unauthorized",
      error: "Missing access_token",
    };
  }
  return runWorker(
    {
      action: "check_image_quota",
      access_token: accessToken,
      proxy: proxy || "",
      timezone_offset_min: timezoneOffsetMin,
    },
    { signal, timeout: 45_000, source },
  );
}

function workerFailure(result, wasSubmitted) {
  const status = Number(result?.http_status) || 502;
  const code = String(result?.error_code || (wasSubmitted ? "worker_timeout" : "upstream_error"));
  const message = String(result?.error || "图片请求失败").slice(0, 240);
  if (code === "content_policy_violation") return new ImageHttpError(400, message, code);
  if (status === 429 || (status === 400 && looksLikeQuotaExhausted(message))) {
    const err = new ImageHttpError(429, "此账号的生图额度已受限，请在恢复后重试。", "image_quota_exhausted");
    const retry = Number(result?.retry_after) || parseResetAfterSeconds(message);
    if (Number.isFinite(retry) && retry > 0) err.retryAfter = Math.ceil(retry);
    return err;
  }
  return new ImageHttpError(status, message, code);
}

function withImageSignal(work, signal) {
  if (signal.aborted) return Promise.reject(abortError());
  return new Promise((resolve, reject) => {
    const stopped = () => reject(abortError());
    signal.addEventListener("abort", stopped, { once: true });
    Promise.resolve().then(() => {
      if (signal.aborted) throw abortError();
      return work();
    }).then(resolve, reject).finally(() => signal.removeEventListener("abort", stopped));
  });
}

export async function executeWebImageGeneration({
  accounts, request, signal, reauthenticate, runWorker = runWebImageWorker,
  proxy = "", resolveProxy = null, workerOptions = {}, maxTotalMs = 300_000,
  onAccountResult, onAcquireSlot, onReleaseSlot, onItem,
} = {}) {
  if (!accounts?.length) throw new ImageHttpError(503, "尚无可用的生图账号。", "pool_empty");
  if (signal?.aborted) throw abortError();
  const count = parseN(request.n);
  const start = Date.now();
  const deadline = start + maxTotalMs;
  const controller = new AbortController();
  const abortAll = () => controller.abort();
  const timer = setTimeout(abortAll, maxTotalMs);
  timer.unref?.();
  signal?.addEventListener("abort", abortAll, { once: true });

  async function note(index, detail) {
    try { await onItem?.(index, detail); } catch { /* Keep completed output deliverable. */ }
  }
  async function report(account, detail) {
    try { await onAccountResult?.({ account, ...detail }); } catch { /* Statistics are best effort. */ }
  }

  async function generateItemWithAccount(account, index, itemSignal, itemSubmittedRef, { failover = false } = {}) {
    const attemptStart = Date.now();
    const binding = { slot: taskAccountBinding(account) };
    const observe = beginObservation(accountCapabilities(account).evidence.webImage);
    const accountProxy = typeof resolveProxy === "function" ? (resolveProxy(account) || "") : (proxy || "");
    let lease;
    let invoked = false;
    let submitted = false;
    let receipt;
    let queueMs;
    let downloadStart;
    let progress = Promise.resolve();
    const enqueue = (event) => {
      if (event.phase === "started") queueMs ??= Date.now() - start;
      if (event.phase === "submitting") {
        submitted = true;
        if (itemSubmittedRef) itemSubmittedRef.submitted = true;
      }
      if (event.phase === "downloading") downloadStart ??= Date.now();
      if (event.phase === "receipt" && isReceipt(event.receipt)) receipt ??= event.receipt;
      progress = progress.then(() => note(index, { state: "running", ...binding, ...(receipt ? { receipt } : {}), queueMs }));
    };
    try {
      if (itemSignal.aborted) throw abortError();
      try { await onItem?.(index, { state: "running", ...binding, ...(failover ? { failover: true } : {}) }); }
      catch { throw new ImageHttpError(507, "无法写入本地任务记录，图片请求尚未提交。", "task_storage_unavailable"); }
      if (itemSignal.aborted) throw abortError();
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw abortError();
      const timeout = Math.max(1, Math.min(180_000, remaining));
      lease = onAcquireSlot?.(account);
      const result = await withImageSignal(() => {
        invoked = true;
        return runWorker({
          ...workerOptions, action: "generate_image", access_token: account.accessToken,
          prompt: request.prompt, model: request.model, model_id: request.model,
          size: request.size || "", quality: request.quality || "auto", output_format: request.output_format || "",
          background: request.background || "auto", frame_count: request.frame_count,
          frame_duration_ms: request.frame_duration_ms, images: request.images || [], masks: request.masks || [],
          proxy: accountProxy, progress_events: true, cleanup_conversation: true,
          poll_timeout_secs: Math.min(120, Math.max(10, Math.floor((timeout - 15_000) / 1000))),
        }, { itemIndex: index, signal: itemSignal, timeout, onProgress: enqueue });
      }, itemSignal);
      await progress;
      if (!result?.ok || !result.data?.[0]?.b64_json) {
        const error = workerFailure(result, submitted);
        error.workerStatus = error.code === "image_quota_exhausted" ? 429 : Number(result?.http_status) || error.status;
        observe(error.workerStatus);
        throw error;
      }
      const image = result.data[0];
      observe(200, { [request.model]: true });
      const elapsed = Date.now() - start;
      const attemptDurationMs = Math.max(0, Date.now() - attemptStart);
      const downloadMs = downloadStart == null ? null : Math.max(0, Date.now() - downloadStart);
      await note(index, { state: "success", ...binding, receipt, image, queueMs: queueMs ?? null,
        upstreamMs: Math.max(0, elapsed - (queueMs || 0) - (downloadMs || 0)), downloadMs });
      await report(account, { success: true, count: 1, httpStatus: 200, durationMs: attemptDurationMs });
      return { image, created: result.created };
    } catch (failure) {
      let error = failure;
      const leftInQueue = runWorker === runWebImageWorker && queueMs == null && !submitted && error?.name === "AbortError";
      if (!(error instanceof ImageHttpError) && invoked && !leftInQueue) {
        error = workerFailure(null, submitted);
        error.workerStatus = Date.now() >= deadline ? 504 : 502;
      } else if (!(error instanceof ImageHttpError) && error?.name !== "AbortError") {
        error = new ImageHttpError(503, "工作进程未启动。", "worker_start_failed");
      }
      await progress;
      const ambiguousSingle = accounts.length === 1 && count > 1 && submitted && (error.status >= 500 || error.code === "worker_timeout");
      const state = ambiguousSingle ? "unknown" : error.name === "AbortError" ? "cancelled" : "failed";
      const recordCode = ambiguousSingle
        ? "result_unknown"
        : (["worker_start_failed", "dependencies_missing"].includes(error.code) && !submitted
            ? "local_pre_submit_failure"
            : error.code || "cancelled");
      await note(index, { state, ...binding, receipt, code: recordCode, queueMs });
      if (invoked && !leftInQueue) {
        await report(account, {
          success: false,
          httpStatus: error.workerStatus || error.status || 503,
          errorCode: error.code,
          rateLimited: error.status === 429,
          retryAfter: error.retryAfter ?? null,
          durationMs: Math.max(0, Date.now() - attemptStart),
        });
      }
      throw error;
    } finally {
      if (lease !== undefined && onReleaseSlot) {
        try { onReleaseSlot(account, lease); } catch { /* A released process can no longer be used here. */ }
      }
    }
  }

  async function ensureAccountToken(rawAccount) {
    let account = rawAccount;
    if (accessTokenState(account?.accessToken).state === "unexpired_unverified") {
      return account;
    }
    if (!reauthenticate) {
      throw new ImageHttpError(401, "当前账号需要重新授权。", "authorization_required");
    }
    try {
      account = await withImageSignal(() => reauthenticate(account), controller.signal);
      if (!account?.accessToken) throw new Error("missing token");
      return account;
    } catch (err) {
      if (err?.name === "AbortError") throw err;
      const msg = String(err?.message || "");
      if (/account_deactivated|deleted or deactivated|已被.*封禁/i.test(msg)) {
        await report(account, {
          success: false,
          httpStatus: 403,
          errorCode: "account_deactivated",
          deactivated: true,
          durationMs: 0,
        });
        throw new ImageHttpError(403, "账号已被 OpenAI 封禁/停用。", "account_deactivated");
      }
      throw new ImageHttpError(401, "当前账号需要重新授权。", "authorization_required");
    }
  }

  try {
    if (count === 1) {
      let lastError;
      let attemptsMade = 0;
      for (let idx = 0; idx < accounts.length; idx++) {
        if (controller.signal.aborted || Date.now() >= deadline) break;
        let account;
        try {
          account = await ensureAccountToken(accounts[idx]);
        } catch (authErr) {
          if (authErr?.name === "AbortError") throw authErr;
          lastError = authErr;
          continue;
        }
        const isFailoverAttempt = attemptsMade > 0;
        attemptsMade++;
        try {
          const item = await generateItemWithAccount(account, 0, controller.signal, null, { failover: isFailoverAttempt });
          const data = [item.image];
          return { created: Number(item.created) || Math.floor(Date.now() / 1000), data, usage: estimateUsage(request, data) };
        } catch (err) {
          if (err?.name === "AbortError") {
            if (signal?.aborted) throw err;
            lastError ??= err;
            break;
          }
          if (err?.code === "content_policy_violation" || err?.status === 400 || err?.code === "task_storage_unavailable") throw err;
          if (err?.status === 401 && reauthenticate && !controller.signal.aborted && Date.now() < deadline) {
            try {
              const renewed = await withImageSignal(() => reauthenticate(account), controller.signal);
              if (renewed?.accessToken) {
                const retried = await generateItemWithAccount(renewed, 0, controller.signal, null, { failover: true });
                const data = [retried.image];
                return { created: Number(retried.created) || Math.floor(Date.now() / 1000), data, usage: estimateUsage(request, data) };
              }
            } catch (reErr) {
              if (reErr?.name === "AbortError" && signal?.aborted) throw reErr;
              if (reErr?.code === "task_storage_unavailable") throw reErr;
              if (/account_deactivated|deleted or deactivated|已被.*封禁/i.test(String(reErr?.message || ""))) {
                await report(account, {
                  success: false,
                  httpStatus: 403,
                  errorCode: "account_deactivated",
                  deactivated: true,
                  durationMs: 0,
                });
              }
              lastError = reErr;
              continue;
            }
          }
          lastError = err;
        }
      }
      if (signal?.aborted) throw abortError();
      throw lastError || new ImageHttpError(504, "Image generation timed out", "timeout");
    }

    // Multi-image single request (n > 1): fan out across available accounts and failover failed slots when other accounts exist.
    const batchController = new AbortController();
    const forwardAbort = () => batchController.abort();
    controller.signal.addEventListener("abort", forwardAbort, { once: true });
    let policyError = null;

    async function runBatchSlot(itemIndex) {
      let lastErr;
      let attemptsMade = 0;
      const maxTries = accounts.length;
      for (let hop = 0; hop < maxTries; hop++) {
        if (batchController.signal.aborted || Date.now() >= deadline) break;
        const rawAccount = accounts[(itemIndex + hop) % accounts.length];
        let account;
        try {
          account = await ensureAccountToken(rawAccount);
        } catch (authErr) {
          if (authErr?.name === "AbortError") throw authErr;
          lastErr = authErr;
          continue;
        }
        const isFailoverAttempt = attemptsMade > 0;
        attemptsMade++;
        try {
          return await generateItemWithAccount(account, itemIndex, batchController.signal, null, { failover: isFailoverAttempt });
        } catch (err) {
          if (err?.code === "content_policy_violation" || err?.code === "task_storage_unavailable") {
            policyError = err;
            batchController.abort();
            throw err;
          }
          if (err?.name === "AbortError") throw err;
          lastErr = err;
          if (accounts.length === 1) throw err;
        }
      }
      throw lastErr || new ImageHttpError(504, "Image generation timed out", "timeout");
    }

    try {
      const outcomes = await Promise.allSettled(Array.from({ length: count }, (_, index) => runBatchSlot(index)));
      if (policyError) throw policyError;
      if (signal?.aborted) throw abortError();
      const completed = outcomes.filter((item) => item.status === "fulfilled").map((item) => item.value);
      if (completed.length) {
        const data = completed.map((item) => item.image);
        return { created: Number(completed[0].created) || Math.floor(Date.now() / 1000), data, usage: estimateUsage(request, data) };
      }
      const errors = outcomes.map((item) => item.reason);
      throw errors[0];
    } finally {
      controller.signal.removeEventListener("abort", forwardAbort);
    }
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abortAll);
  }
}
