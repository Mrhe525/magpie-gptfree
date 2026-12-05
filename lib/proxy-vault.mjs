/**
 * Owner-local encrypted proxy vault (`proxy-vault.enc.json`, AES-256-GCM using
 * the same `master.key` as `pool.enc.json`).
 *
 * Allows authenticated HTTP(S) and SOCKS5(h) proxies (e.g. residential/ISP
 * sticky proxy pools) without ever storing credentials in plaintext
 * `pool-settings.json`, logs, or unmasked UI payloads.
 */
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { chmod, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { join } from "node:path";
import { accountSlotTag } from "./pool-connection.mjs";
import { poolDir } from "./pool-vault.mjs";
import { withVaultLock } from "./vault-lock.mjs";

const NAME = "proxy-vault.enc.json";
const KEYFILE = "master.key";
const FORMAT = 1;
const MAX_PROXY_POOL_SIZE = 64;
const SLOT_TAG_RE = /^s[0-9a-f]{10}$/;
const ALLOWED_PROTOCOLS = new Set(["http:", "https:", "socks5:", "socks5h:"]);
let rrCursor = 0;

export function validateExtendedProxyUrl(raw) {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (!value) return { ok: true, proxy: "" };
  if (/[\r\n\t\s]/.test(value) || value.length > 512) {
    return { error: "代理地址格式不正确" };
  }
  let u;
  try { u = new URL(value); } catch {
    return { error: "代理地址格式不正确" };
  }
  if (!ALLOWED_PROTOCOLS.has(u.protocol) || !u.hostname) {
    return { error: "代理只允许 http(s):// 或 socks5(h):// URL" };
  }
  return { ok: true, proxy: value };
}

export function isExtendedProxy(url) {
  const value = typeof url === "string" ? url.trim() : "";
  if (!value) return false;
  try {
    const u = new URL(value);
    return Boolean(u.username || u.password || u.protocol === "socks5:" || u.protocol === "socks5h:");
  } catch {
    return false;
  }
}

export function maskProxyUrl(raw) {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (!value) return "";
  try {
    const u = new URL(value);
    if (!u.username && !u.password) return value;
    const userPart = u.username ? `${decodeURIComponent(u.username)}:***@` : "***@";
    return `${u.protocol}//${userPart}${u.host}${u.pathname === "/" ? "" : u.pathname}`;
  } catch {
    return value.replace(/:\/\/[^/@]*@/, "://***@");
  }
}

export function validateExtendedProxyConfig(proxyPatch) {
  if (!proxyPatch || typeof proxyPatch !== "object") return { ok: true };
  if (proxyPatch.defaultProxy !== undefined) {
    const check = validateExtendedProxyUrl(proxyPatch.defaultProxy);
    if (check.error) return { error: `默认代理无效：${check.error}` };
  }
  if (proxyPatch.proxyPool !== undefined) {
    const rawList = Array.isArray(proxyPatch.proxyPool)
      ? proxyPatch.proxyPool
      : (typeof proxyPatch.proxyPool === "string" ? proxyPatch.proxyPool.split(/[\r\n]+/) : null);
    if (!rawList) return { error: "代理池格式不正确" };
    let count = 0;
    for (let i = 0; i < rawList.length; i++) {
      const line = String(rawList[i] ?? "").trim();
      if (!line) continue;
      count++;
      if (count > MAX_PROXY_POOL_SIZE) return { error: `代理池最多支持 ${MAX_PROXY_POOL_SIZE} 个地址` };
      const check = validateExtendedProxyUrl(line);
      if (check.error) return { error: `代理池第 ${i + 1} 行无效：${check.error}` };
    }
  }
  return { ok: true };
}

/**
 * Rehydrate any masked placeholder entries (`user:***@host:port`) sent back
 * from the GUI using the existing decrypted vault values so saving unrelated
 * settings never clobbers real proxy passwords.
 */
export function mergeProxyPatchWithVault(existingVault, proxyPatch) {
  const cur = {
    defaultProxy: existingVault?.defaultProxy || "",
    proxyPool: Array.isArray(existingVault?.proxyPool) ? existingVault.proxyPool : [],
    stickyBySlot: existingVault?.stickyBySlot !== false,
  };
  if (!proxyPatch || typeof proxyPatch !== "object") return cur;

  const byMask = new Map();
  if (cur.defaultProxy) byMask.set(maskProxyUrl(cur.defaultProxy), cur.defaultProxy);
  for (const p of cur.proxyPool) byMask.set(maskProxyUrl(p), p);

  const unmask = (val) => {
    const s = String(val ?? "").trim();
    if (!s) return "";
    if (s.includes("***@") && byMask.has(s)) return byMask.get(s);
    return s;
  };

  const nextDefault = proxyPatch.defaultProxy !== undefined
    ? unmask(proxyPatch.defaultProxy)
    : cur.defaultProxy;

  let nextPool = cur.proxyPool;
  if (proxyPatch.proxyPool !== undefined) {
    const rawList = Array.isArray(proxyPatch.proxyPool)
      ? proxyPatch.proxyPool
      : (typeof proxyPatch.proxyPool === "string" ? proxyPatch.proxyPool.split(/[\r\n]+/) : []);
    const seen = new Set();
    nextPool = [];
    for (const item of rawList) {
      const restored = unmask(item);
      const check = validateExtendedProxyUrl(restored);
      if (!check.ok || !check.proxy || seen.has(check.proxy)) continue;
      seen.add(check.proxy);
      nextPool.push(check.proxy);
      if (nextPool.length >= MAX_PROXY_POOL_SIZE) break;
    }
  }
  const nextSticky = typeof proxyPatch.stickyBySlot === "boolean" ? proxyPatch.stickyBySlot : cur.stickyBySlot;
  return {
    defaultProxy: validateExtendedProxyUrl(nextDefault).proxy || "",
    proxyPool: nextPool,
    stickyBySlot: nextSticky,
  };
}

async function syncedWrite(file, data) {
  const handle = await open(file, "wx", 0o600);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally { await handle.close(); }
}

async function ensureKey(root) {
  await mkdir(root, { recursive: true, mode: 0o700 });
  const file = join(root, KEYFILE);
  try {
    await syncedWrite(file, randomBytes(32));
  } catch (err) {
    if (err.code !== "EEXIST") throw err;
  }
  const key = await readFile(file);
  if (key.length !== 32) throw new Error("本地加密密钥无效");
  try { await chmod(file, 0o600); } catch {}
  return key;
}

export function emptyProxyVault() {
  return { defaultProxy: "", proxyPool: [], stickyBySlot: true };
}

export async function readProxyVault({ root = poolDir() } = {}) {
  if (!root) return emptyProxyVault();
  let raw;
  try { raw = await readFile(join(root, NAME), "utf8"); }
  catch (err) {
    if (err.code === "ENOENT") return emptyProxyVault();
    return emptyProxyVault();
  }
  try {
    const blob = JSON.parse(raw);
    if (blob?.version !== FORMAT || typeof blob?.iv !== "string" ||
        typeof blob?.tag !== "string" || typeof blob?.data !== "string") {
      return emptyProxyVault();
    }
    const key = await readFile(join(root, KEYFILE));
    if (key.length !== 32) return emptyProxyVault();
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(blob.iv, "base64"));
    decipher.setAuthTag(Buffer.from(blob.tag, "base64"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(blob.data, "base64")), decipher.final(),
    ]);
    const parsed = JSON.parse(plaintext.toString("utf8"));
    return {
      defaultProxy: validateExtendedProxyUrl(parsed?.defaultProxy).proxy || "",
      proxyPool: (Array.isArray(parsed?.proxyPool) ? parsed.proxyPool : [])
        .map((p) => validateExtendedProxyUrl(p).proxy || "")
        .filter(Boolean)
        .slice(0, MAX_PROXY_POOL_SIZE),
      stickyBySlot: typeof parsed?.stickyBySlot === "boolean" ? parsed.stickyBySlot : true,
    };
  } catch {
    return emptyProxyVault();
  }
}

export async function writeProxyVault(config, { root = poolDir() } = {}) {
  const normalized = {
    defaultProxy: validateExtendedProxyUrl(config?.defaultProxy).proxy || "",
    proxyPool: (Array.isArray(config?.proxyPool) ? config.proxyPool : [])
      .map((p) => validateExtendedProxyUrl(p).proxy || "")
      .filter(Boolean)
      .slice(0, MAX_PROXY_POOL_SIZE),
    stickyBySlot: typeof config?.stickyBySlot === "boolean" ? config.stickyBySlot : true,
  };
  if (!root) return normalized;
  return withVaultLock(root, "proxy", async () => {
    const target = join(root, NAME);
    if (!normalized.defaultProxy && !normalized.proxyPool.length) {
      await rm(target, { force: true }).catch(() => {});
      return normalized;
    }
    const key = await ensureKey(root);
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    const ct = Buffer.concat([
      cipher.update(JSON.stringify(normalized), "utf8"), cipher.final(),
    ]);
    const blob = JSON.stringify({
      version: FORMAT,
      iv: iv.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
      data: ct.toString("base64"),
    });
    const tmp = join(root, "." + NAME + "-" + randomBytes(8).toString("hex") + ".tmp");
    try {
      await syncedWrite(tmp, blob);
      await rename(tmp, target);
    } finally {
      await rm(tmp, { force: true }).catch(() => {});
    }
    return normalized;
  });
}

/**
 * Resolve the effective proxy for an account, preferring encrypted vault entries
 * (supporting authenticated HTTP(S) and SOCKS5(h)) over plaintext settings.
 */
export function resolveVaultAccountProxy(vault, settings, emailOrSlotTag = "", overrideProxy = "") {
  const explicit = typeof overrideProxy === "string" ? overrideProxy.trim() : "";
  if (explicit) return explicit;
  const vPool = Array.isArray(vault?.proxyPool) && vault.proxyPool.length ? vault.proxyPool : [];
  const sPool = Array.isArray(settings?.proxy?.proxyPool) && settings.proxy.proxyPool.length ? settings.proxy.proxyPool : [];
  const pool = vPool.length ? vPool : sPool;
  const sticky = vPool.length
    ? vault?.stickyBySlot !== false
    : settings?.proxy?.stickyBySlot !== false;
  if (pool.length > 0) {
    let slot = "";
    if (typeof emailOrSlotTag === "string") {
      const trimmed = emailOrSlotTag.trim();
      if (SLOT_TAG_RE.test(trimmed.toLowerCase())) slot = trimmed.toLowerCase();
      else if (trimmed.includes("@")) slot = accountSlotTag(trimmed);
    }
    if (sticky && slot) {
      const hash = Number.parseInt(slot.slice(1, 9), 16);
      if (Number.isFinite(hash)) return pool[Math.abs(hash) % pool.length];
    }
    return pool[rrCursor++ % pool.length];
  }
  return vault?.defaultProxy || settings?.proxy?.defaultProxy || "";
}

export function maskedProxyView(vault, settings) {
  const vHasAny = Boolean(vault?.defaultProxy) || (Array.isArray(vault?.proxyPool) && vault.proxyPool.length > 0);
  const rawDefault = vHasAny ? (vault.defaultProxy || "") : (settings?.proxy?.defaultProxy || "");
  const rawPool = vHasAny ? (vault.proxyPool || []) : (settings?.proxy?.proxyPool || []);
  const stickyBySlot = vHasAny ? vault.stickyBySlot !== false : settings?.proxy?.stickyBySlot !== false;
  return {
    defaultProxy: maskProxyUrl(rawDefault),
    proxyPool: rawPool.map(maskProxyUrl),
    stickyBySlot,
    hasAuthProxy: isExtendedProxy(rawDefault) || rawPool.some(isExtendedProxy),
    encrypted: vHasAny,
  };
}
