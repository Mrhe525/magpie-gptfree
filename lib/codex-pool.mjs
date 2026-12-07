/**
 * Standalone temporary access-token pool for ChatGPT's Codex backend.
 * This does NOT modify Magpie's native Codex accounts, and does not
 * pretend that access-only tokens have a refresh token.
 *
 * An access token is only admitted after OpenAI's own /codex/models endpoint
 * returns a non-empty model list. JWT exp is just a preflight hint.
 */
import { accountCapabilities, beginObservation, currentImageObservation, isCurrentEvidence } from "./pool-capabilities.mjs";
import { getTaskStore, setTaskExecutor } from "./task-store.mjs";
import { recordChatRequest, recordImageRequest } from "./provider-tasks.mjs";
import { matchesRegistration, registeredClient } from "./oauth-registration.mjs";
import { taskAccountBinding } from "./task-binding.mjs";
import { accessTokenState } from "./credentials.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { listPool, poolDir, renewBrowserGrant, upsertPool } from "./pool-vault.mjs";
import { appendPoolEvent } from "./pool-event.mjs";
import { CONNECTION_FAILED, poolAuthType, REAUTHORIZE } from "./oauth-registration.mjs";
import { readSettings, resolveAccountProxy } from "./pool-settings.mjs";
import { emptyProxyVault, readProxyVault, recordProxyOutcome, resolveVaultAccountProxy } from "./proxy-vault.mjs";
import { join } from "node:path";
import { loginHTTPAccount } from "./dsh-http-auth.mjs";
import { refreshCodexToken } from "./web-oauth.mjs";
import {
  buildWebTextModelCatalog,
  requiredTextCapabilities,
  executeWebTextGeneration,
} from "./chatgpt-web-text.mjs";
import {
  ImageHttpError,
  buildImageModelCatalog,
  checkWebImageQuota,
  executeWebImageGeneration,
  isImageModelId,
  parseImageRequest,
} from "./chatgpt-web-image.mjs";
import {
  defaultStatsFile,
  cleanQuota,
  deriveImageAvailability,
  imageCatalogView,
  isAccountUnavailable,
  readPoolStats,
  recordImageCall,
  recordQuotaCheck,
  recordWebAuthorization,
  sanitizeStatsMessage,
} from "./pool-stats.mjs";
export const CODEX_BASE = "https://chatgpt.com/backend-api/codex";
export const CODEX_VERSION = "0.164.0";
const MODEL_URL = CODEX_BASE + "/models?client_version=" + encodeURIComponent(CODEX_VERSION);
const MODEL_ID = /^[a-zA-Z0-9._:-]{1,128}$/;
const modelPrompts = new Map();
const pendingAuth = new Map();
const failedReauthUntil = new Map();
const inFlightImageBySlot = new Map();
let nextIndex = 0;

const MAX_CONCURRENT_REAUTH = 3;
const REAUTH_FAIL_COOLDOWN_MS = 15_000;
let activeReauths = 0;
const reauthWaiters = [];

async function runWithAuthSlot(fn) {
  if (activeReauths >= MAX_CONCURRENT_REAUTH) {
    await new Promise((resolve) => reauthWaiters.push(resolve));
  }
  activeReauths++;
  try {
    return await fn();
  } finally {
    activeReauths--;
    const next = reauthWaiters.shift();
    if (next) next();
  }
}

export function getInFlightImageCount(emailOrTag) {
  const tag = typeof emailOrTag === "string" && /^s[0-9a-f]{10}$/.test(emailOrTag)
    ? emailOrTag
    : (typeof emailOrTag === "string" && emailOrTag.includes("@") ? accountSlotTag(emailOrTag) : "");
  return tag ? (inFlightImageBySlot.get(tag) || 0) : 0;
}

function acquireImageSlot(account) {
  const tag = typeof account?.email === "string" ? accountSlotTag(account.email) : "";
  if (!tag) return "";
  inFlightImageBySlot.set(tag, (inFlightImageBySlot.get(tag) || 0) + 1);
  return tag;
}

function releaseImageSlot(tag) {
  if (!tag) return;
  const cur = inFlightImageBySlot.get(tag) || 0;
  if (cur <= 1) inFlightImageBySlot.delete(tag);
  else inFlightImageBySlot.set(tag, cur - 1);
}

const EVENTS_FILE = "pool-events.jsonl";
let eventsFileOverride;
let cachedSettings = null;
let cachedProxyVault = null;
let cachedSettingsAt = 0;
const ROTATION_CACHE_MS = 5000;

/**
 * Read runtime settings (rotation + sticky proxy + encrypted proxy vault), cached briefly so bursts do
 * not re-read pool-settings.json on every call. Fails open to defaults.
 */
async function resolveRuntimeSettings() {
  const nowMs = Date.now();
  if (cachedSettings && nowMs - cachedSettingsAt < ROTATION_CACHE_MS) {
    return { settings: cachedSettings, proxyVault: cachedProxyVault || emptyProxyVault() };
  }
  let settings;
  let proxyVault;
  try { settings = await readSettings(); }
  catch {
    settings = {
      rotation: { strategy: "preferred", skipRateLimited: true, respectPreferredSlot: true, prioritySlots: [] },
      proxy: { defaultProxy: "", proxyPool: [], stickyBySlot: true },
    };
  }
  try { proxyVault = await readProxyVault(); }
  catch { proxyVault = emptyProxyVault(); }
  cachedSettings = settings;
  cachedProxyVault = proxyVault;
  cachedSettingsAt = nowMs;
  return { settings, proxyVault };
}

async function resolveRotationSettings() {
  return (await resolveRuntimeSettings()).settings.rotation;
}

function runtimeProxyFor(runtime, emailOrSlot, overrideProxy = "") {
  if (overrideProxy) return overrideProxy;
  if (!runtime) return "";
  return resolveVaultAccountProxy(runtime.proxyVault, runtime.settings, emailOrSlot, "") ||
    resolveAccountProxy(runtime.settings, emailOrSlot, "");
}

export function invalidateRotationCache() {
  cachedSettings = null;
  cachedProxyVault = null;
  cachedSettingsAt = 0;
}

/**
 * Append one JSON line to `poolDir()/pool-events.jsonl`. The file is rotated
 * (old copy kept as `.1`) once it passes 2 MiB.
 *
 * It records slot tags and error codes only — never emails, tokens or URLs —
 * and every failure is swallowed, because logging must not break a request.
 *
 * Disabled under `node --test` unless a test points `setPoolEventsFile()` at a
 * temp file, so the suite never pollutes the real diagnostic log.
 */
function logPoolEvent(entry, eventTime = Date.now()) {
  if (eventsFileOverride === undefined && process.env.NODE_TEST_CONTEXT) return Promise.resolve();
  const file = eventsFileOverride !== undefined
    ? eventsFileOverride
    : join(poolDir(), EVENTS_FILE);
  if (!file) return Promise.resolve();
  return appendPoolEvent(entry, { file, eventTime });
}

export function setPoolEventsFile(file) {
  eventsFileOverride = file === null ? null : file;
}

function accessClaims(token) {
  try {
    const payload = String(token).split(".")[1];
    if (!payload || payload.length > 65536) return {};
    return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch { return {}; }
}

function getAccountID(token) {
  const c = accessClaims(token);
  return c?.["https://api.openai.com/auth"]?.chatgpt_account_id ||
    c?.chatgpt_account_id || "";
}

export function isWebOnlyToken(token) {
  const claims = accessClaims(token);
  if (!claims) return false;
  if (getAccountID(token)) return false;
  return String(claims.client_id || "") === "app_2SKx67EdpoN0G6j64rFvigXD"
    || Boolean(claims["https://api.openai.com/auth"] || claims["https://api.openai.com/profile"]);
}

export function isCodexToken(token) {
  return !isWebOnlyToken(token);
}

function upstreamHeaders(token, accountID, streaming) {
  const h = new Headers({
    Authorization: "Bearer " + token,
    originator: "magpie_gptfree",
    "User-Agent": `MagpieGPTFree/${CODEX_VERSION}`,
    version: CODEX_VERSION,
    "OpenAI-Beta": "responses=experimental",
    Accept: streaming ? "text/event-stream" : "application/json",
  });
  if (accountID) h.set("chatgpt-account-id", accountID);
  if (streaming) h.set("Content-Type", "application/json");
  return h;
}

export function parseCodexCatalog(payload) {
  if (!Array.isArray(payload?.models)) throw new Error("Codex models response is invalid");
  const models = {};
  for (const item of payload.models.slice(0, 256)) {
    const id = item?.slug;
    if (typeof id !== "string" || !MODEL_ID.test(id) ||
      Object.hasOwn(Object.prototype, id) || (item.visibility && item.visibility !== "list")) continue;
    const title = typeof item.display_name === "string" ? item.display_name : id;
    const prompt = item?.model_messages?.instructions_template || item?.base_instructions;
    if (typeof prompt === "string" && prompt.length <= 150000) modelPrompts.set(id, prompt);
    models[id] = {
      id, name: title,
      api: { id, url: CODEX_BASE, npm: "@ai-sdk/openai" },
      provider: { npm: "@ai-sdk/openai" },
      tool_call: item.supports_tools === true || (item.supports_tools !== false && item.supports_parallel_tool_calls === true),
      inputModalities: Array.isArray(item.input_modalities) ? item.input_modalities : [],
      namedToolChoice: item.supports_named_tool_choice === true,
      requiredToolChoice: item.supports_required_tool_choice === true,
      free: true,
      cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
      limit: { context: Number(item.context_window) || 200000, output: 32000 },
    };
  }
  if (!Object.keys(models).length) throw new Error("Codex did not provide usable models");
  return models;
}

function diagnosticIds(items) {
  if (!Array.isArray(items)) return [];
  const ids = items.slice(0, 256).map((item) => typeof item === "string" ? item : item?.slug ?? item?.id);
  return [...new Set(ids.filter((id) => typeof id === "string" && MODEL_ID.test(id)))];
}

export async function verifyAccessToken(token, { fetcher = fetch, signal, expectedEmail = "", proxy = "" } = {}) {
  const failure = (reason, status = null) => ({ accepted: false, status, reason, models: {} });
  if (accessTokenState(token).state !== "unexpired_unverified")
    return failure("expired_or_unverified");
  const claims = accessClaims(token);
  const who = String(claims.email || "").trim().toLowerCase();
  if (who && expectedEmail && who !== expectedEmail.trim().toLowerCase())
    return failure("identity_mismatch");
  const channel = expectedEmail ? accountCapabilities({ email: expectedEmail, accessToken: token }).evidence.codex : null;
  const observe = channel && beginObservation(channel);
  const denials = channel?.denials;
  const h = upstreamHeaders(token, getAccountID(token), false);
  let response;
  try {
    response = await fetcher(MODEL_URL, {
      headers: h, method: "GET", redirect: "error",
      signal: signal || AbortSignal.timeout(15000),
      ...(proxy && typeof globalThis.Bun !== "undefined" ? { proxy } : {}),
    });
  } catch {
    return failure("network_error");
  }
  if (!response.ok) {
    observe?.(response.status);
    return failure("status_" + response.status, response.status);
  }
  try {
    const payload = await response.json();
    if (channel && channel.denials === denials) {
      channel.available = diagnosticIds(payload?.available_models ?? payload?.available);
      channel.requestable = diagnosticIds(payload?.requestable_models ?? payload?.requestable);
    }
    const models = parseCodexCatalog(payload);
    if (observe && !observe(response.status, models, true)) return failure("superseded", response.status);
    return { accepted: true, models, status: response.status, reason: null };
  } catch {
    return failure("invalid_catalog", response.status);
  }
}

export function prepareCodexBody(raw) {
  let b;
  try { b = typeof raw === "string" ? JSON.parse(raw) : structuredClone(raw); }
  catch { throw new Error("Cannot decode Responses request body"); }
  if (!b || typeof b !== "object" || Array.isArray(b))
    throw new Error("Responses request body is not an object");
  for (const key of [
    "max_output_tokens", "max_completion_tokens", "temperature", "top_p",
    "previous_response_id", "user", "safety_identifier", "prompt_cache_options",
  ]) delete b[key];
  if (!["priority", "ultrafast"].includes(b.service_tier)) delete b.service_tier;
  if (typeof b.input === "string")
    b.input = [{ type: "message", role: "user", content: [{ type: "input_text", text: b.input }] }];
  if (!Array.isArray(b.input)) b.input = [];
  b.input = b.input.filter((item) => item?.type !== "item_reference").map((item) => {
    if (!item || typeof item !== "object") return item;
    const copy = { ...item };
    delete copy.id;
    if (["message", "reasoning"].includes(copy.type)) delete copy.status;
    if (copy.role === "system") copy.role = "developer";
    return copy;
  });
  const own = typeof b.instructions === "string" ? b.instructions.trim() : "";
  const standard = modelPrompts.get(b.model);
  if (standard && own && standard !== own) {
    b.input.unshift({
      type: "message", role: "developer",
      content: [{ type: "input_text", text: own }],
    });
    b.instructions = standard;
  } else if (standard) b.instructions = standard;
  b.store = false;
  b.stream = true;
  b.tool_choice ??= "auto";
  if (b.parallel_tool_calls === undefined) b.parallel_tool_calls = true;
  if (!b.text) b.text = { verbosity: "medium" };
  if (b.reasoning?.effort === "ultra") b.reasoning.effort = "max";
  if (b.reasoning?.effort !== "none") {
    if (b.reasoning && !b.reasoning.summary) b.reasoning.summary = "auto";
    if (!Array.isArray(b.include)) b.include = [];
    if (!b.include.includes("reasoning.encrypted_content"))
      b.include.push("reasoning.encrypted_content");
  }
  return JSON.stringify(b);
}

export async function renewAccount(account, {
  authenticate = loginHTTPAccount,
  refreshOAuth = refreshCodexToken,
  verify = verifyAccessToken,
  save = upsertPool,
  proxy = "",
  bypassCooldown = false,
} = {}) {
  const key = JSON.stringify([poolDir(), account.email, account.generation, account.revision]);
  const prior = pendingAuth.get(key);
  if (prior) return prior;
  const passwordLogin = poolAuthType(account) === "http" && Boolean(account.password);
  const failKey = `${poolDir()}::${String(account.email || "").toLowerCase()}`;
  if (passwordLogin && authenticate === loginHTTPAccount && !bypassCooldown) {
    const until = failedReauthUntil.get(failKey) || 0;
    if (until > Date.now()) {
      throw new Error("DSH HTTP 授权冷却中，请稍后重试");
    }
  }
  const task = passwordLogin ? runWithAuthSlot(async () => {
    // Same standalone DSH HTTP path for initial login and token expiry/401.
    // No browser/GUI popup is started by automatic reauthentication.
    try {
      const { tokens } = await authenticate(account, proxy ? { proxy } : undefined);
      const verified = await verify(tokens.access, { expectedEmail: account.email, proxy });
      if (!verified.accepted)
        throw new Error("HTTP 登录返回的 Platform Token 不能用于当前 Magpie 模型接口");
      const record = { ...account, accessToken: tokens.access, updatedAt: new Date().toISOString() };
      const saved = await save(record, { expected: account });
      if (saved?.generation) Object.assign(record, { generation: saved.generation, revision: saved.revision });
      failedReauthUntil.delete(failKey);
      return record;
    } catch (err) {
      if (authenticate === loginHTTPAccount) {
        failedReauthUntil.set(failKey, Date.now() + REAUTH_FAIL_COOLDOWN_MS);
      }
      throw err;
    }
  }) : renewBrowserGrant(account, (args) => refreshOAuth({ ...args, ...(proxy ? { proxy } : {}) })).then(async record => {
    const verified = await verify(record.accessToken, { expectedEmail: record.email, proxy });
    if (!verified.accepted) throw new Error(verified.reason === "network_error" ? CONNECTION_FAILED : REAUTHORIZE);
    return record;
  });
  pendingAuth.set(key, task);
  try { return await task; }
  finally { pendingAuth.delete(key); }
}

function orderAccountsForSlot(accounts, preferredSlot = "", rotate = false, options = {}) {
  if (!Array.isArray(accounts) || !accounts.length) return [];
  const { respectPreferredSlot = true, rotationStep = null } = options;
  const takeStep = () => (Number.isInteger(rotationStep) ? rotationStep : nextIndex++);
  if (respectPreferredSlot && typeof preferredSlot === "string" && preferredSlot) {
    const hit = accounts.findIndex((a) => typeof a?.email === "string" && accountSlotTag(a.email) === preferredSlot);
    if (hit >= 0) {
      const primary = accounts[hit];
      const others = accounts.filter((_, i) => i !== hit);
      if (rotate && others.length > 1) {
        const start = takeStep() % others.length;
        return [primary, ...others.slice(start), ...others.slice(0, start)];
      }
      return [primary, ...others];
    }
  }
  if (!rotate) return accounts.slice();
  const start = takeStep() % accounts.length;
  return [...accounts.slice(start), ...accounts.slice(0, start)];
}

/**
 * Reorder the pool according to the configured rotation strategy.
 *
 * `preferred`  upstream's behaviour: whatever order the caller produced.
 * `roundRobin` rotate the starting point every call so load spreads evenly.
 * `quotaFirst` accounts with the most remaining quota go first.
 *
 * Rate-limited accounts are always pushed to the back, in every strategy, so a
 * dead account can never lead the queue again.
 */
export function rotateAccountsForTest(accounts, stats, options = {}) {
  return applyRotationStrategy(accounts, stats, options);
}

function applyRotationStrategy(accounts, stats, options = {}) {
  const {
    strategy = "preferred",
    skipRateLimited = true,
    preferredSlot = "",
    respectPreferredSlot = true,
    prioritySlots = [],
  } = options;
  if (!Array.isArray(accounts) || accounts.length < 2) return accounts.slice();

  const quotaOf = (account) => {
    const tag = typeof account?.email === "string" ? accountSlotTag(account.email) : "";
    const entry = tag ? stats?.accounts?.[tag] : null;
    const quota = entry?.imageQuota;
    // Unknown quota sorts after any known-positive value but before zero, so a
    // never-checked account does not outrank a confirmed-healthy one.
    return typeof quota === "number" && Number.isFinite(quota) ? quota : -1;
  };
  const isLimited = (account) =>
    Boolean(stats) && typeof account?.email === "string" && isAccountUnavailable(account.email, stats);
  const healthPenalty = (account) => {
    const tag = typeof account?.email === "string" ? accountSlotTag(account.email) : "";
    const inFlight = tag ? (inFlightImageBySlot.get(tag) || 0) : 0;
    const rec = tag ? stats?.accounts?.[tag] : null;
    const fails = rec?.consecutiveFails ? Number(rec.consecutiveFails) : 0;
    let historyPenalty = 0;
    const recent = Array.isArray(rec?.recentOutcomes) ? rec.recentOutcomes : [];
    if (recent.length >= 5) {
      const recentFails = recent.filter((x) => x === 0).length;
      const failRate = recentFails / recent.length;
      if (failRate >= 0.6) historyPenalty = 3;
      else if (failRate >= 0.4) historyPenalty = 2;
      else if (failRate >= 0.25) historyPenalty = 1;
    } else {
      const sCalls = rec?.successCalls ? Number(rec.successCalls) : 0;
      const fCalls = rec?.failCalls ? Number(rec.failCalls) : 0;
      const totalCalls = sCalls + fCalls;
      if (totalCalls >= 5) {
        const failRate = fCalls / totalCalls;
        if (failRate >= 0.6) historyPenalty = 3;
        else if (failRate >= 0.4) historyPenalty = 2;
        else if (failRate >= 0.25) historyPenalty = 1;
      }
    }
    // Prefer idle, zero-fail, high-success-rate slots; softly deprioritize flaky accounts
    // using the recent sliding window so recovered accounts aren't permanently penalized.
    return inFlight * 2 + Math.min(5, fails) * 2 + historyPenalty;
  };
  const prioritySet = new Set(
    Array.isArray(prioritySlots)
      ? prioritySlots.filter((s) => typeof s === "string" && /^s[0-9a-f]{10}$/.test(s))
      : [],
  );
  const isPriority = (account) =>
    prioritySet.size > 0 && typeof account?.email === "string" && prioritySet.has(accountSlotTag(account.email));

  // Use one shared step per request so partitioning into priority/normal or
  // available/parked sub-groups never advances the counter twice (which would
  // alias modulo 2 when both groups have even sizes).
  const rotationStep = nextIndex++;

  const orderGroup = (group) => {
    if (group.length < 2) return group.slice();
    // "roundRobin" always rotates the starting slot so load spreads across the pool;
    // "preferred" and "quotaFirst" honour respectPreferredSlot when configured.
    const pinPreferred = strategy !== "roundRobin" && respectPreferredSlot;
    const base = orderAccountsForSlot(group, preferredSlot, true, {
      respectPreferredSlot: pinPreferred,
      rotationStep,
    });
    if (strategy !== "quotaFirst") {
      // Load-balance lightly by active in-flight count + recent failure penalty
      // while keeping identical order when all slots are idle and clean.
      const sorted = [...base].sort((a, b) => healthPenalty(a) - healthPenalty(b));
      if (pinPreferred && preferredSlot) {
        const idx = sorted.findIndex((a) => typeof a?.email === "string" && accountSlotTag(a.email) === preferredSlot);
        if (idx > 0 && healthPenalty(sorted[idx]) <= 1) {
          const [p] = sorted.splice(idx, 1);
          sorted.unshift(p);
        }
      }
      return sorted;
    }
    // Stable: equal quotas keep their rotation order, breaking ties by lower load/fails.
    let sorted = [...base].sort((a, b) => {
      const qDiff = quotaOf(b) - quotaOf(a);
      if (qDiff !== 0) return qDiff;
      return healthPenalty(a) - healthPenalty(b);
    });
    const preferred = respectPreferredSlot && preferredSlot
      ? base.find((a) => typeof a?.email === "string" && accountSlotTag(a.email) === preferredSlot)
      : null;
    if (preferred && !isLimited(preferred)) {
      sorted = [preferred, ...sorted.filter((a) => a !== preferred)];
    }
    return sorted;
  };

  const splitByPriority = (group) => {
    if (!prioritySet.size) return orderGroup(group);
    const high = [];
    const normal = [];
    for (const account of group) (isPriority(account) ? high : normal).push(account);
    return [...orderGroup(high), ...orderGroup(normal)];
  };

  if (!skipRateLimited || !stats) return splitByPriority(accounts);
  const available = [];
  const parked = [];
  for (const account of accounts) (isLimited(account) ? parked : available).push(account);
  return [...splitByPriority(available), ...splitByPriority(parked)];
}

const catalogReads = new WeakMap();
const CATALOG_BURST = 4;
const CATALOG_TIMEOUT_MS = 4000;
const CATALOG_CACHE_MS = 30_000;

function catalogReadFor(account, channel, fetcher, allowStart, proxy = "") {
  let byFetcher = catalogReads.get(channel);
  if (!byFetcher) catalogReads.set(channel, byFetcher = new WeakMap());
  const previous = byFetcher.get(fetcher);
  if (previous && (!previous.finished || (previous.denials === channel.denials && previous.expires > Date.now()))) {
    return { promise: previous.promise, started: false };
  }
  if (!allowStart) return { promise: null, started: false };
  const entry = {};
  entry.promise = verifyAccessToken(account.accessToken, {
    expectedEmail: account.email, fetcher, signal: AbortSignal.timeout(CATALOG_TIMEOUT_MS), proxy,
  }).then(probe => {
    entry.finished = true;
    entry.denials = channel.denials;
    entry.expires = Date.now() + (probe.accepted || probe.status ? CATALOG_CACHE_MS : 3000);
    return probe;
  });
  byFetcher.set(fetcher, entry);
  return { promise: entry.promise, started: true };
}

export async function discoverPoolModels({ read = listPool, fetcher = fetch, preferredSlot = "", statsFile, statsStore } = {}) {
  const all = await read();
  const runtime = read === listPool ? await resolveRuntimeSettings() : null;
  const accounts = preferredSlot ? all.filter(account => accountSlotTag(account.email) === preferredSlot) : all;
  const text = buildWebTextModelCatalog(CODEX_BASE);
  const image = buildImageModelCatalog(CODEX_BASE);
  let remaining = CATALOG_BURST;
  const work = [];
  for (const account of accounts) {
    if (accessTokenState(account.accessToken).state !== "unexpired_unverified") continue;
    const { evidence } = accountCapabilities(account);
    const accProxy = runtime ? runtimeProxyFor(runtime, account.email, "") : "";
    const lookup = catalogReadFor(account, evidence.codex, fetcher, remaining > 0, accProxy);
    if (lookup.started) remaining--;
    work.push(Promise.resolve(lookup.promise).then(probe => ({ account, evidence, probe })));
  }
  const results = await Promise.all(work);
  const stats = read === listPool || statsStore || statsFile ? await readPoolStats({ statsFile, statsStore }) : null;
  const models = {};
  const trials = new Set();
  for (const { account, evidence, probe } of results) {
    if (!isCurrentEvidence(account, evidence)) continue;
    if (probe?.accepted && evidence.codex.models === probe.models) {
      for (const [id, model] of Object.entries(probe.models)) models[id] ??= structuredClone(model);
    }
    for (const id of Object.keys(evidence.webText.models)) {
      if (Object.hasOwn(text, id)) models[id] ??= text[id];
    }
    if (!probe || probe.reason === "identity_mismatch") continue;
    const view = imageCatalogView(account, stats);
    if (!view.canGenerate) continue;
    for (const id of view.verified) models[id] ??= { ...image[id], name: `${image[id].name}（支持 1–4 张）` };
    for (const id of view.trial) trials.add(id);
  }
  for (const id of trials) {
    models[id] ??= { ...image[id], name: `${image[id].name}（手动试用，支持 1–4 张，可能消耗生图额度）` };
  }
  return models;
}

export function isDeactivatedReason(value) {
  return /account_deactivated|deleted or deactivated|已被.*封禁|已停用/i.test(String(value || ""));
}

function friendlyRefreshReason(err) {
  const message = String(err?.message || "");
  if ([REAUTHORIZE, CONNECTION_FAILED].includes(message)) return message;
  if (isDeactivatedReason(message)) return "账号已被 OpenAI 封禁/停用（account_deactivated）";
  const known = /DSH HTTP|Platform Token|没有返回可用|未找到可用 Python|HTTP 登录|认证后端|不能用于当前 Magpie/.test(message);
  return known ? sanitizeStatsMessage(message, 180) :
    "检测或刷新授权失败；请检查账号、TOTP、网络或代理";
}

function friendlyQuotaError(res) {
  const status = Number(res?.http_status || 502);
  const code = String(res?.error_code || "");
  if (status === 401 || code === "unauthorized") {
    return "网页鉴权 401（Token 无 chatgpt.com 网页权限或已失效）";
  }
  if (status === 403 || code === "forbidden") {
    return "网页端拒绝访问 (403)";
  }
  if (status === 504 || code === "worker_timeout" || code === "timeout") {
    return "查询生图额度超时，请检查网络或 HTTP(S) 代理";
  }
  if (code === "dependencies_missing" || code === "worker_start_failed") {
    return "Python 生图 Worker 环境不可用";
  }
  return sanitizeStatsMessage(res?.error) || "查询生图额度失败，请检查网络或代理";
}

const pendingQuotaChecks = new Map();

export async function probeAccountImageQuota(account, options = {}) {
  const target = options.statsStore ?? (options.statsFile === undefined ? defaultStatsFile() : options.statsFile);
  let checks = pendingQuotaChecks.get(target);
  if (!checks) {
    checks = new Map();
    pendingQuotaChecks.set(target, checks);
  }
  const key = JSON.stringify([account?.email, account?.accessToken]);
  if (checks.has(key)) return checks.get(key);
  const check = checkAccountQuota(account, options).finally(() => {
    checks.delete(key);
    if (!checks.size) pendingQuotaChecks.delete(target);
  });
  checks.set(key, check);
  return check;
}

async function checkAccountQuota(account, {
  source = "manual", proxy = "", timezoneOffsetMin = -480, runWorker, statsFile, statsStore, signal,
} = {}) {
  const targetStats = {
    ...(statsFile !== undefined ? { statsFile } : {}),
    ...(statsStore !== undefined ? { statsStore } : {}),
  };
  if (!account || typeof account.email !== "string" || !account.email.includes("@")) {
    return {
      ok: false,
      imageQuota: null,
      restoreAt: null,
      hasImageLimit: null,
      planType: null,
      rateLimited: false,
      error: "账号记录无效",
      httpStatus: 400,
      errorCode: "invalid_account",
      renewed: false,
      account,
    };
  }

  const baseline = (await readPoolStats(targetStats)).accounts[accountSlotTag(account.email)];
  const skipDueToAuthLock = source === "sweep" && baseline?.requiresAuthorization === true;
  const effectiveProxy = proxy || (!runWorker ? runtimeProxyFor(await resolveRuntimeSettings(), account.email, "") : "");
  let res;
  try {
    res = !skipDueToAuthLock && accessTokenState(account.accessToken).state === "unexpired_unverified"
      ? await checkWebImageQuota({ accessToken: account.accessToken, proxy: effectiveProxy, timezoneOffsetMin, signal, runWorker, source })
      : { ok: false, http_status: 401, error_code: "unauthorized" };
  } catch (error) {
    if (signal?.aborted) throw error;
    res = { ok: false, http_status: 502, error_code: "worker_error", error: "额度查询失败" };
  }

  if (res?.ok === true) {
    const imageQuota = cleanQuota(res.quota);
    const rawReset = res.restore_at || null;
    const hasImageLimit = typeof res.has_image_limit === "boolean" ? res.has_image_limit : null;
    const planType = res.plan_type || null;
    const updated = await recordQuotaCheck({
      email: account.email,
      quota: imageQuota,
      baseline: baseline || {},
      restoreAt: rawReset,
      hasImageLimit,
      planType,
    }, targetStats);
    return {
      ok: true,
      imageQuota,
      restoreAt: updated?.accounts?.[accountSlotTag(account.email)]?.restoreAt || null,
      hasImageLimit,
      planType,
      rateLimited: imageQuota === 0,
      error: null,
      httpStatus: 200,
      errorCode: "",
      renewed: false,
      account,
    };
  }

  if (Number(res?.http_status) === 429 || res?.error_code === "rate_limited") {
    const updatedStats = await recordQuotaCheck({
      email: account.email,
      rateLimited: true,
      retryAfter: res?.retry_after ?? null,
      restoreAt: res?.restore_at ?? null,
    }, targetStats);
    const slotRec = updatedStats?.accounts?.[accountSlotTag(account.email)];
    return {
      ok: true,
      imageQuota: 0,
      restoreAt: slotRec?.restoreAt || null,
      hasImageLimit: true,
      planType: slotRec?.planType || null,
      rateLimited: true,
      error: null,
      httpStatus: 429,
      errorCode: "rate_limited",
      renewed: false,
      account,
    };
  }

  const errMsg = friendlyQuotaError(res);
  await recordQuotaCheck({ email: account.email, error: errMsg, httpStatus: Number(res?.http_status) || 502 }, targetStats);
  return {
    ok: false,
    imageQuota: null,
    restoreAt: null,
    hasImageLimit: null,
    planType: null,
    rateLimited: false,
    error: errMsg,
    httpStatus: Number(res?.http_status || 502),
    errorCode: String(res?.error_code || "quota_check_failed"),
    renewed: false,
    account,
  };
}

export async function refreshPoolAccount(account, {
  fetcher = fetch, verify = verifyAccessToken, reauthenticate = renewAccount,
  proxy = "", forceRenew = false,
  includeQuota = false, quotaOnly = false, timezoneOffsetMin = -480,
  runWorker, statsFile, statsStore, signal,
} = {}) {
  if (!account || typeof account.email !== "string")
    return { ok: false, status: "failed", renewed: false, reason: "账号记录无效" };

  const resolvedStats = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (verify === verifyAccessToken && reauthenticate === renewAccount
      ? { statsFile: defaultStatsFile() }
      : { statsFile: null });
  const canUpdateStats = Boolean(resolvedStats.statsStore) || resolvedStats.statsFile !== null;
  const effectiveProxy = proxy || (verify === verifyAccessToken && reauthenticate === renewAccount
    ? runtimeProxyFor(await resolveRuntimeSettings(), account.email, "")
    : "");

  if (!includeQuota && !quotaOnly) {
    try {
      if (!forceRenew && accessTokenState(account.accessToken).state === "unexpired_unverified") {
        const probe = await verify(account.accessToken, { fetcher, expectedEmail: account.email, proxy: effectiveProxy });
        if (probe.accepted) {
          if (canUpdateStats) await recordWebAuthorization(account.email, resolvedStats);
          return {
            ok: true,
            status: "valid",
            renewed: false,
            tokenState: "unexpired_unverified",
            modelCount: Object.keys(probe.models || {}).length,
          };
        }
      }
      const updated = await reauthenticate(account, { proxy: effectiveProxy });
      if (canUpdateStats) await recordWebAuthorization(account.email, resolvedStats);
      return {
        ok: true,
        status: "renewed",
        renewed: true,
        tokenState: accessTokenState(updated?.accessToken || "").state,
      };
    } catch (err) {
      const reason = friendlyRefreshReason(err);
      const deactivated = isDeactivatedReason(err?.message || reason);
      if (deactivated && canUpdateStats) {
        await recordQuotaCheck({ email: account.email, error: reason, httpStatus: 401 }, resolvedStats).catch(() => {});
      }
      return { ok: false, status: "failed", renewed: false, reason, deactivated };
    }
  }

  if (quotaOnly) {
    try {
      const quotaProbe = await probeAccountImageQuota(account, {
        proxy: effectiveProxy,
        timezoneOffsetMin,
        runWorker,
        reauthenticate,
        ...resolvedStats,
        signal,
      });
      const wasRenewed = quotaProbe.renewed;
      const tokenState = accessTokenState(quotaProbe.account?.accessToken || account?.accessToken || "").state;
      if (quotaProbe.ok) {
        return {
          ok: true,
          status: wasRenewed ? "renewed" : "valid",
          renewed: wasRenewed,
          tokenState,
          quotaOk: true,
          imageQuota: quotaProbe.imageQuota,
          quotaResetAt: quotaProbe.restoreAt,
          hasImageLimit: quotaProbe.hasImageLimit,
          planType: quotaProbe.planType,
          quotaError: null,
        };
      }
      return {
        ok: false,
        status: "failed",
        renewed: wasRenewed,
        tokenState,
        reason: quotaProbe.error || "生图额度查询失败",
        quotaOk: false,
        imageQuota: null,
        quotaResetAt: null,
        hasImageLimit: null,
        planType: null,
        quotaError: quotaProbe.error || "生图额度查询失败",
      };
    } catch (err) {
      return {
        ok: false,
        status: "failed",
        renewed: false,
        reason: friendlyRefreshReason(err),
        quotaOk: false,
        quotaError: friendlyRefreshReason(err),
      };
    }
  }

  let baseResult;
  let currentAccount = account;
  try {
    let acceptedLive = false;
    if (!forceRenew && accessTokenState(account.accessToken).state === "unexpired_unverified") {
      const probe = await verify(account.accessToken, { fetcher, expectedEmail: account.email, proxy: effectiveProxy });
      if (probe.accepted) {
        acceptedLive = true;
        baseResult = {
          ok: true,
          status: "valid",
          renewed: false,
          tokenState: "unexpired_unverified",
          modelCount: Object.keys(probe.models || {}).length,
        };
      }
    }
    if (acceptedLive) {
      if (canUpdateStats) await recordWebAuthorization(account.email, resolvedStats);
    } else {
      currentAccount = await reauthenticate(account, { proxy: effectiveProxy });
      if (canUpdateStats) await recordWebAuthorization(account.email, resolvedStats);
      baseResult = {
        ok: true,
        status: "renewed",
        renewed: true,
        tokenState: accessTokenState(currentAccount?.accessToken || "").state,
      };
    }
  } catch (err) {
    const reason = friendlyRefreshReason(err);
    const deactivated = isDeactivatedReason(err?.message || reason);
    if (deactivated && canUpdateStats) {
      await recordQuotaCheck({ email: account.email, error: reason, httpStatus: 401 }, resolvedStats).catch(() => {});
    }
    return { ok: false, status: "failed", renewed: false, reason, deactivated };
  }

  const quotaProbe = await probeAccountImageQuota(currentAccount, {
    proxy: effectiveProxy,
    timezoneOffsetMin,
    runWorker,
    reauthenticate,
    ...resolvedStats,
    signal,
  });
  return {
    ...baseResult,
    renewed: Boolean(baseResult.renewed || quotaProbe.renewed),
    status: quotaProbe.renewed ? "renewed" : baseResult.status,
    tokenState: accessTokenState(quotaProbe.account?.accessToken || currentAccount?.accessToken || "").state,
    quotaOk: quotaProbe.ok,
    imageQuota: quotaProbe.imageQuota,
    quotaResetAt: quotaProbe.restoreAt,
    hasImageLimit: quotaProbe.hasImageLimit,
    planType: quotaProbe.planType,
    quotaError: quotaProbe.error || null,
  };
}

function jsonResponse(payload, status = 200, headers = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function handleChatProbe(rawBody) {
  let model = "";
  try {
    const text = rawBody instanceof Uint8Array ? Buffer.from(rawBody).toString("utf8") :
      rawBody instanceof ArrayBuffer ? Buffer.from(rawBody).toString("utf8") :
      String(rawBody || "");
    const parsed = text ? JSON.parse(text) : {};
    model = String(parsed?.model || "").trim();
  } catch {}
  if (isImageModelId(model)) {
    return jsonResponse({
      error: {
        message: "This image model does not support /v1/chat/completions; use /v1/images/generations or /v1/images/edits instead.",
        type: "invalid_request_error",
      },
    }, 400);
  }
  return jsonResponse({
    error: {
      message: "Codex models on this provider require /v1/responses instead of /v1/chat/completions.",
      type: "invalid_request_error",
    },
  }, 400);
}

export async function poolFetch(input, init, {
  read = listPool, fetcher = fetch, reauthenticate = renewAccount, preferredSlot = "",
  runWorker, webTextRunner, proxy = "", statsFile, statsStore, codexFailover,
  taskStore = read === listPool ? getTaskStore() : null, onImageItem,
} = {}) {
  let dest;
  try { dest = new URL(String(input)); }
  catch { throw new Error("Invalid Magpie request URL"); }
  if (dest.origin !== "https://chatgpt.com" || dest.username || dest.password || dest.hash)
    throw new Error("GPTFree plugin only forwards Codex /responses and /images endpoints");

  if (dest.pathname === "/backend-api/codex/chat/completions") {
    return handleChatProbe(init?.body);
  }

  if (dest.pathname === "/backend-api/codex/images/generations" ||
      dest.pathname === "/backend-api/codex/images/edits") {
    let parsedReq;
    try {
      parsedReq = await parseImageRequest(dest.pathname, init?.body, init?.headers);
    } catch (err) {
      if (err instanceof ImageHttpError) {
        return jsonResponse({
          error: {
            message: err.message,
            type: "invalid_request_error",
            ...(err.code ? { code: err.code } : {}),
          },
        }, err.status);
      }
      return jsonResponse({ error: { message: "Invalid image request", type: "invalid_request_error" } }, 400);
    }

    return recordImageRequest(taskStore, parsedReq, dest.pathname.endsWith("/edits"), init?.signal,
      (onItem = onImageItem) => fetchImage(parsedReq, init, { read, preferredSlot, reauthenticate, runWorker, proxy, statsFile, statsStore, onItem }));
  }

  if (dest.pathname !== "/backend-api/codex/responses")
    throw new Error("GPTFree plugin only forwards Codex /responses and /images endpoints");
  let rawParsed;
  try {
    rawParsed = JSON.parse(String(init?.body || "{}"));
    if (!rawParsed || typeof rawParsed !== "object" || Array.isArray(rawParsed)) {
      throw new Error("invalid body");
    }
  } catch {
    return new Response('{"error":{"message":"Invalid Responses request"}}', {
      status: 400, headers: { "content-type": "application/json" },
    });
  }
  return recordChatRequest(taskStore, rawParsed.model, init?.signal,
    () => fetchChat(rawParsed, init, { read, preferredSlot, reauthenticate, fetcher, webTextRunner, proxy, statsFile, statsStore, codexFailover }));
}

async function fetchImage(parsedReq, init, { read, preferredSlot, reauthenticate = renewAccount, runWorker, proxy, statsFile, statsStore, onItem }) {
  const accounts = await read();
  if (!accounts.length) {
    return jsonResponse({ error: { message: "GPTFree pool is empty; import accounts first" } }, 503);
  }

  const resolvedStats = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (read === listPool ? { statsFile: defaultStatsFile() } : { statsFile: null });

  const stats = await readPoolStats(resolvedStats);
  const nowMs = Date.now();
  const reasons = {};
  const resets = [];
  const primary = [];
  const fallback = [];
  for (const account of accounts) {
    const slotRec = stats?.accounts?.[accountSlotTag(account?.email || "")];
    if (slotRec?.deactivated === true) {
      reasons.deactivated = (reasons.deactivated || 0) + 1;
      continue;
    }
    const view = deriveImageAvailability(account, stats, nowMs);
    if (view.canGenerate) {
      primary.push(account);
      continue;
    }
    reasons[view.state] = (reasons[view.state] || 0) + 1;
    if (view.state === "limited" && Date.parse(view.quotaResetAt) > nowMs) {
      resets.push(Date.parse(view.quotaResetAt));
    }
    // Allow fallback on unchecked/recheck/cooldown accounts or accounts with refresh credentials;
    // only skip accounts explicitly known to be actively rate-limited right now.
    const hasReauthCreds = Boolean(account?.password && account?.totp) || Boolean(account?.refreshToken);
    if (view.state !== "limited" && (view.state !== "needs_renew" || hasReauthCreds)) {
      fallback.push(account);
    }
  }
  const candidates = primary.length ? primary : fallback;
  if (!candidates.length) {
    const status = reasons.limited === accounts.length ? 429 : (reasons.needs_renew === accounts.length || reasons.deactivated === accounts.length) ? 401 : 503;
    const code = status === 429 ? "image_quota_exhausted" : status === 401 ? "unauthorized" : "image_unavailable";
    const headers = status === 429 && resets.length
      ? { "retry-after": String(Math.ceil((Math.min(...resets) - nowMs) / 1000)) } : {};
    return jsonResponse({ error: { code, message: status === 429 ? "生图额度受限，请等待复查。" : status === 401 ? "请重新授权。" : "当前账号暂不可生图，请在侧栏查看额度和冷却状态。", reasons } }, status, headers);
  }
  const runtime = read === listPool ? await resolveRuntimeSettings() : null;
  const rotation = runtime ? runtime.settings.rotation : {};
  const proxyFor = (acc) => runtimeProxyFor(runtime, acc?.email, proxy);
  const ordered = [
    ...applyRotationStrategy(candidates, stats, { ...rotation, preferredSlot }),
    ...(primary.length && fallback.length ? applyRotationStrategy(fallback, stats, { ...rotation, preferredSlot }) : []),
  ];
  let tried = 0;

  try {
    const result = await executeWebImageGeneration({
      onItem,
      accounts: ordered,
      request: parsedReq,
      signal: init?.signal,
      reauthenticate: (acc) => reauthenticate(acc, { proxy: proxyFor(acc) }),
      ...(runWorker ? { runWorker } : {}),
      proxy,
      resolveProxy: proxyFor,
      onAcquireSlot: (acc) => acquireImageSlot(acc),
      onReleaseSlot: (_acc, token) => releaseImageSlot(token),
      onAccountResult: async (evt) => {
        tried++;
        const eventTime = Date.now();
        const usedProxy = proxyFor(evt.account);
        if (usedProxy) {
          if (evt.success === true) recordProxyOutcome(usedProxy, true, eventTime);
          else if (["network_error", "worker_timeout", "timeout", "upstream_502", "upstream_503", "upstream_504", "proxy_error"].includes(evt.errorCode)) {
            recordProxyOutcome(usedProxy, false, eventTime);
          }
        }
        const isDeactivated = evt.deactivated === true || isDeactivatedReason(evt.errorCode);
        try {
          if (!resolvedStats.statsStore && !resolvedStats.statsFile) return;
          await recordImageCall({
            email: evt.account?.email,
            model: parsedReq.model,
            observation: currentImageObservation(evt.account),
            success: evt.success === true,
            count: evt.count || 1,
            rateLimited: evt.rateLimited === true,
            retryAfter: evt.retryAfter ?? null,
            httpStatus: evt.httpStatus ?? null,
            error: evt.errorCode || "",
            deactivated: isDeactivated,
            eventTime,
          }, { ...resolvedStats, eventsFile: eventsFileOverride });
        } finally {
          // Import older log entries before appending this call's audit event.
          await logPoolEvent({
            event: "image_call",
            slot: accountSlotTag(evt.account?.email || ""),
            ok: evt.success === true,
            status: evt.httpStatus ?? null,
            code: evt.errorCode || "",
            rateLimited: evt.rateLimited === true,
            retryAfter: evt.retryAfter ?? null,
            durationMs: typeof evt.durationMs === "number" ? Math.max(0, Math.round(evt.durationMs)) : undefined,
            pooled: accounts.length - ordered.length,
            tried,
          }, eventTime);
        }
      },
    });
    return jsonResponse(result, 200);
  } catch (err) {
    if (err?.name === "AbortError") throw err;
    if (err instanceof ImageHttpError) {
      return jsonResponse({
        error: {
          message: err.message,
          type: err.status === 400 ? "invalid_request_error" : "server_error",
          ...(err.code ? { code: err.code } : {}),
        },
      }, err.status, err.retryAfter ? { "retry-after": String(err.retryAfter) } : {});
    }
    return jsonResponse({ error: { message: "Image generation failed", type: "server_error" } }, 503);
  }
}

async function fetchChat(rawParsed, init, { read, preferredSlot, reauthenticate, fetcher, webTextRunner, proxy, statsFile, statsStore, codexFailover }) {
  const required = requiredTextCapabilities(rawParsed);
  const accounts = await read();
  if (!accounts.length && !required.length) return new Response('{"error":{"message":"GPTFree pool is empty; import accounts first"}}', {
    status: 503, headers: { "content-type": "application/json" },
  });
  const resolvedStats = (statsFile !== undefined || statsStore !== undefined)
    ? { ...(statsFile !== undefined ? { statsFile } : {}), ...(statsStore !== undefined ? { statsStore } : {}) }
    : (read === listPool ? { statsFile: defaultStatsFile() } : { statsFile: null });
  const stats = (resolvedStats.statsStore || resolvedStats.statsFile)
    ? await readPoolStats(resolvedStats).catch(() => null)
    : null;
  const activeAccounts = stats
    ? accounts.filter((a) => stats?.accounts?.[accountSlotTag(a?.email || "")]?.deactivated !== true)
    : accounts;
  const poolCandidates = activeAccounts.length ? activeAccounts : accounts;
  const runtime = read === listPool ? await resolveRuntimeSettings() : null;
  const rotation = runtime
    ? runtime.settings.rotation
    : { strategy: "preferred", skipRateLimited: false, respectPreferredSlot: true, prioritySlots: [] };
  const ordered = applyRotationStrategy(poolCandidates, stats, {
    ...rotation,
    preferredSlot,
    skipRateLimited: false,
  });
  const proxyFor = (acc) => runtimeProxyFor(runtime, acc?.email, proxy);
  const chatProxy = ordered[0] ? proxyFor(ordered[0]) : (proxy || "");
  const webTextAccounts = ordered.filter((a) => isWebOnlyToken(a?.accessToken));

  let codexAccounts = ordered.filter((a) => !isWebOnlyToken(a?.accessToken));
  if (required.length) {
    const match = codexAccounts.find((account) => {
      if (accessTokenState(account.accessToken).state !== "unexpired_unverified") return false;
      const { models } = accountCapabilities(account).evidence.codex;
      if (typeof rawParsed.model !== "string" || !Object.hasOwn(models, rawParsed.model)) return false;
      const model = models[rawParsed.model];
      return required.every((cap) => {
        if (cap === "tools") return model.tool_call;
        if (cap === "specified_tool") return model.tool_call && model.namedToolChoice;
        if (cap === "required_tool") return model.tool_call && model.requiredToolChoice;
        if (["image", "file", "audio"].includes(cap)) return model.inputModalities.includes(cap);
        return false;
      });
    });
    if (!match) return jsonResponse({ error: { code: "unsupported_capability", type: "invalid_request_error",
      message: `No verified interface for the requested model and capabilities: ${required.join(", ")}` } }, 400);
    codexAccounts = [match];
  }

  const chatStart = Date.now();
  const webTextOpts = {
    reauthenticate: (acc, opts) => reauthenticate(acc, { proxy: opts?.proxy || proxyFor(acc) }),
    signal: init?.signal,
    proxy: chatProxy,
    resolveProxy: proxyFor,
    failover: !required.length && ordered.length > 1,
  };

  if (!required.length && typeof webTextRunner === "function") {
    const resp = await executeWebTextGeneration(
      init?.body,
      webTextAccounts.length ? webTextAccounts : ordered,
      { ...webTextOpts, worker: webTextRunner },
    );
    void logPoolEvent({
      event: "text_call",
      slot: ordered[0]?.email ? accountSlotTag(ordered[0].email) : undefined,
      ok: resp.status >= 200 && resp.status < 300,
      status: resp.status,
      rateLimited: resp.status === 429,
      durationMs: Math.max(0, Date.now() - chatStart),
    });
    return resp;
  }

  if (!codexAccounts.length) {
    const resp = await executeWebTextGeneration(init?.body, ordered, webTextOpts);
    void logPoolEvent({
      event: "text_call",
      slot: ordered[0]?.email ? accountSlotTag(ordered[0].email) : undefined,
      ok: resp.status >= 200 && resp.status < 300,
      status: resp.status,
      rateLimited: resp.status === 429,
      durationMs: Math.max(0, Date.now() - chatStart),
    });
    return resp;
  }

  let body;
  try { body = prepareCodexBody(init?.body); }
  catch { return new Response('{"error":{"message":"Invalid Responses request"}}', { status: 400, headers: { "content-type": "application/json" } }); }

  const pinnedSlot = Boolean(preferredSlot && rotation.respectPreferredSlot !== false);
  const failOverOn429 = !pinnedSlot && (codexFailover !== undefined ? Boolean(codexFailover) : rotation.skipRateLimited === true);
  const maxCodexTries = (!required.length && !pinnedSlot && codexAccounts.length > 1)
    ? Math.min(codexAccounts.length, 4)
    : 1;
  let lastResp = null;
  for (let idx = 0; idx < maxCodexTries; idx++) {
    let account = codexAccounts[idx];
    const accProxy = proxyFor(account);
    if (accessTokenState(account.accessToken).state !== "unexpired_unverified") {
      if (!matchesRegistration(account, registeredClient()) && poolAuthType(account) !== "http") {
        lastResp = jsonResponse({ error: { code: "unauthorized", message: "请重新授权当前账号。" } }, 401);
        if (idx + 1 < maxCodexTries) continue;
        return lastResp;
      }
      try { account = await reauthenticate(account, { proxy: accProxy }); }
      catch {
        lastResp = jsonResponse({ error: { code: "unauthorized", message: "当前授权需要重新连接。" } }, 401);
        if (idx + 1 < maxCodexTries) continue;
        return lastResp;
      }
    }
    const headers = upstreamHeaders(account.accessToken, getAccountID(account.accessToken), true);
    const key = rawParsed?.prompt_cache_key;
    if (typeof key === "string" && key.length < 256) {
      headers.set("session-id", key);
      headers.set("thread-id", key);
    }
    const observe = beginObservation(accountCapabilities(account).evidence.codex);
    try {
      const response = await fetcher(CODEX_BASE + "/responses", {
        method: "POST", body, headers, redirect: "error", signal: init?.signal,
        ...(accProxy && typeof globalThis.Bun !== "undefined" ? { proxy: accProxy } : {}),
      });
      observe(response.status);
      if (accProxy) recordProxyOutcome(accProxy, response.status < 500);
      void logPoolEvent({
        event: "text_call",
        slot: accountSlotTag(account.email),
        ok: response.ok,
        status: response.status,
        rateLimited: response.status === 429,
        durationMs: Math.max(0, Date.now() - chatStart),
        tried: idx + 1,
      });
      const shouldFailover = idx + 1 < maxCodexTries && (
        response.status >= 500
        || response.status === 401
        || (response.status === 429 && failOverOn429)
      );
      if (response.ok || !shouldFailover) {
        return response;
      }
      lastResp = response;
    } catch (err) {
      if (init?.signal?.aborted) throw err;
      if (accProxy) recordProxyOutcome(accProxy, false);
      void logPoolEvent({
        event: "text_call",
        slot: accountSlotTag(account.email),
        ok: false,
        status: 502,
        code: "upstream_unavailable",
        durationMs: Math.max(0, Date.now() - chatStart),
        tried: idx + 1,
      });
      lastResp = jsonResponse({ error: { code: "upstream_unavailable", message: "连接中断，请查看任务记录。" } }, 502);
    }
  }
  return lastResp || jsonResponse({ error: { code: "upstream_unavailable", message: "连接中断，请查看任务记录。" } }, 502);
}

// A retry is an explicit operation on a single definitely-unsubmitted item.
// Read its original vault generation again. A removed account cannot be substituted.
export async function retryTaskImage({ slot, input, signal, onProgress }, {
  read = listPool, runWorker, statsFile = defaultStatsFile(), statsStore,
} = {}) {
  let itemCode;
  const edited = input.images?.length > 0;
  const asFiles = (files) => (files || []).map(file => ({ b64_json: file.b64, filename: file.filename, mime_type: file.mime_type }));
  const response = await poolFetch(CODEX_BASE + (edited ? "/images/edits" : "/images/generations"), {
    method: "POST", signal, body: { ...input, n: 1, images: asFiles(input.images), masks: asFiles(input.masks) },
  }, {
    read: async () => (await read()).filter(row => taskAccountBinding(row) === slot).slice(0, 1),
    statsFile, statsStore, runWorker, taskStore: null,
    async onImageItem(_index, patch) {
      if (patch.code) itemCode = patch.code;
      if (patch.state === "running" || patch.state === "success") await onProgress?.(patch);
    },
  });
  const payload = await response.json();
  if (response.ok && payload.data?.[0]) return { image: payload.data[0] };
  const code = itemCode || payload?.error?.code || "unauthorized";
  throw Object.assign(new Error("补做未完成，请查看分项状态。"), { code, status: response.status });
}
setTaskExecutor(retryTaskImage);
