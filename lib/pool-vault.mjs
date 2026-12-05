/**
 * Owner-local, encrypted token pool. The key stays in the owner's home
 * directory; it is NOT a hardware-backed OS keychain. A compromise of the
 * same OS user can read both files, so we never claim otherwise.
 *
 * Only completed operator-registered browser grants can add refresh credentials.
 */
import { completedBrowserGrant } from "./web-oauth.mjs";
import { matchesRegistration, poolAuthType, registeredClient, CONNECTION_FAILED, REAUTHORIZE } from "./oauth-registration.mjs";
import { withVaultLock } from "./vault-lock.mjs";
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { chmod, mkdir, open, readFile, rename, rm, stat } from "node:fs/promises";

const NAME = "pool.enc.json";
const KEYFILE = "master.key";
const FORMAT = 1;
const MAX_RECORDS = 1000;
const readCache = new Map();

function cloneRows(rows) {
  return rows.map((row) => ({ ...row }));
}

function cacheKey(root) {
  return resolve(root);
}

async function updateReadCache(root, rows) {
  try {
    const [poolSt, keySt] = await Promise.all([
      stat(join(root, NAME)),
      stat(join(root, KEYFILE)),
    ]);
    readCache.set(cacheKey(root), {
      mtimeMs: poolSt.mtimeMs,
      size: poolSt.size,
      keyMtimeMs: keySt.mtimeMs,
      rows: cloneRows(rows),
    });
  } catch {
    readCache.delete(cacheKey(root));
  }
}

export function poolDir() {
  return resolve(process.env.MAGPIE_GPTFREE_HOME || join(homedir(), ".magpie-gptfree"));
}

async function syncedWrite(file, data) {
  const handle = await open(file, "wx", 0o600);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally { await handle.close(); }
}

async function machineKey(root) {
  const file = join(root, KEYFILE);
  try {
    await syncedWrite(file, randomBytes(32));
  } catch (err) {
    if (err.code !== "EEXIST") throw err;
  }
  const key = await readFile(file);
  if (key.length !== 32) throw new Error("本地号池加密密钥无效；拒绝读取凭证");
  try { await chmod(file, 0o600); } catch {}
  return key;
}

async function readUnlocked(root, key) {
  let file;
  try { file = await readFile(join(root, NAME), "utf8"); }
  catch (err) {
    if (err.code === "ENOENT") return [];
    throw err;
  }
  let blob;
  try { blob = JSON.parse(file); }
  catch { throw new Error("本地号池数据文件无法解析"); }
  if (blob?.version !== FORMAT || typeof blob?.iv !== "string" ||
      typeof blob?.tag !== "string" || typeof blob?.data !== "string")
    throw new Error("本地号池数据文件格式无效");
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(blob.iv, "base64"));
    decipher.setAuthTag(Buffer.from(blob.tag, "base64"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(blob.data, "base64")), decipher.final(),
    ]);
    const records = JSON.parse(plaintext.toString("utf8"));
    if (!Array.isArray(records) || records.length > MAX_RECORDS)
      throw new Error("invalid size");
    return records.map(row => ({ ...row, authType: poolAuthType(row) }));
  } catch {
    throw new Error("本地号池解密失败；检查当前系统用户/密钥及文件完整性");
  }
}

async function storeUnlocked(root, key, rows) {
  if (rows.length > MAX_RECORDS) throw new Error("号池账号数量超过 1000");
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([
    cipher.update(JSON.stringify(rows), "utf8"), cipher.final(),
  ]);
  const blob = JSON.stringify({
    version: FORMAT, iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"), data: ct.toString("base64"),
  });
  const tmp = join(root, "." + NAME + "-" + randomBytes(8).toString("hex") + ".tmp");
  try {
    await syncedWrite(tmp, blob);
    await rename(tmp, join(root, NAME));
    if (process.platform !== "win32") {
      const directory = await open(root, "r");
      try { await directory.sync(); } finally { await directory.close(); }
    }
    await updateReadCache(root, rows);
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
}

async function transaction(root, work) {
  return withVaultLock(root, "pool", async () => {
    const key = await machineKey(root);
    const rows = await readUnlocked(root, key);
    return work(rows, () => storeUnlocked(root, key, rows));
  });
}

export async function listPool({ root = poolDir() } = {}) {
  const ck = cacheKey(root);
  try {
    const [poolSt, keySt] = await Promise.all([
      stat(join(root, NAME)),
      stat(join(root, KEYFILE)),
    ]);
    const cached = readCache.get(ck);
    if (
      cached &&
      cached.mtimeMs === poolSt.mtimeMs &&
      cached.size === poolSt.size &&
      cached.keyMtimeMs === keySt.mtimeMs
    ) {
      return cloneRows(cached.rows);
    }
    // Atomic rename writes ensure a lock-free snapshot read sees either the complete
    // previous or complete next ciphertext; fall back to locked read on any transient race.
    const key = await readFile(join(root, KEYFILE));
    if (key.length === 32) {
      const rows = await readUnlocked(root, key);
      readCache.set(ck, {
        mtimeMs: poolSt.mtimeMs,
        size: poolSt.size,
        keyMtimeMs: keySt.mtimeMs,
        rows: cloneRows(rows),
      });
      return cloneRows(rows);
    }
  } catch (err) {
    if (err?.code === "ENOENT") {
      readCache.delete(ck);
      return [];
    }
  }
  const rows = await transaction(root, (r) => r);
  await updateReadCache(root, rows);
  return cloneRows(rows);
}

export async function inspectPoolVault({ root = poolDir() } = {}) {
  try {
    if (!(await stat(join(root, NAME))).isFile()) return 'unreadable';
  } catch (error) {
    return error.code === 'ENOENT' ? 'new' : 'unreadable';
  }
  try {
    const path = join(root, KEYFILE);
    const info = await stat(path);
    if (!info.isFile() || info.size !== 32) return 'unreadable';
    await readUnlocked(root, await readFile(path));
    return 'readable';
  } catch {
    return 'unreadable';
  }
}

export async function upsertPool(record, { root = poolDir(), expected } = {}) {
  return transaction(root, async (rows, commit) => {
    if (!record || typeof record.email !== "string" ||
        typeof record.password !== "string" || typeof record.totp !== "string" ||
        typeof record.accessToken !== "string" || !record.accessToken)
      throw new Error("号池记录缺少账号凭证");
    const grant = completedBrowserGrant(record);
    const item = {
      authType: record.password ? "http" : "oauth",
      email: record.email.trim().toLowerCase(),
      password: record.password,
      totp: record.totp,
      accessToken: record.accessToken,
      updatedAt: new Date().toISOString(),
    };
    const i = rows.findIndex((r) => r.email === item.email);
    const previous = rows[i];
    if (previous?.password && !item.password) throw new Error("已有密码账号，请先移除再授权");
    if (expected || record.generation) assertVersion(previous, expected || record);
    item.generation = expected || record.generation ? previous.generation || randomUUID() : randomUUID();
    item.revision = (previous?.revision || 0) + 1;
    if (grant && !item.password && record.refreshToken) {
      Object.assign(item, { oauthSource: "registered-browser-pkce", oauthClientId: grant.clientId, oauthRedirectUri: grant.redirectUri });
      if (!matchesRegistration(item, registeredClient())) throw new Error(REAUTHORIZE);
      item.refreshToken = record.refreshToken;
    }
    if (i < 0) rows.push(item);
    else rows[i] = item;
    await commit();
    return { updated: i >= 0, total: rows.length, generation: item.generation, revision: item.revision };
  });
}

function assertVersion(row, expected) {
  if (!row || row.generation !== expected.generation || row.revision !== expected.revision ||
      (!row.generation && row.accessToken !== expected.accessToken)) throw new Error(REAUTHORIZE);
}

// Consume the old grant durably before contacting the provider. If the host
// exits or rotation cannot be committed, another process cannot replay it.
export async function renewBrowserGrant(account, refresh, root = poolDir()) {
  if (!/^[0-9a-f-]{36}$/.test(account.generation || "")) throw new Error(REAUTHORIZE);
  return withVaultLock(root, account.generation, async () => {
    const registration = registeredClient();
    const reserved = await transaction(root, async (rows, commit) => {
      const row = rows.find(r => r.email === account.email);
      if (row?.generation !== account.generation || !matchesRegistration(row, registration) || !row.refreshToken) {
        throw new Error(REAUTHORIZE);
      }
      if (row.revision !== account.revision) return { current: row };
      const refreshToken = row.refreshToken;
      delete row.refreshToken;
      row.accessToken = "";
      row.revision++;
      row.updatedAt = new Date().toISOString();
      await commit();
      return { refreshToken, expected: row };
    });
    if (reserved.current) return reserved.current;
    try {
      const tokens = await refresh({ clientId: registration.clientId, refreshToken: reserved.refreshToken });
      return await transaction(root, async (rows, commit) => {
        const row = rows.find(r => r.email === account.email);
        assertVersion(row, reserved.expected);
        if (!matchesRegistration(row, registeredClient()) || !tokens?.accessToken || !tokens.refreshToken) throw new Error(REAUTHORIZE);
        Object.assign(row, { accessToken: tokens.accessToken, refreshToken: tokens.refreshToken,
          revision: row.revision + 1, updatedAt: new Date().toISOString() });
        await commit();
        return row;
      });
    } catch (err) {
      // A rename may have succeeded even when the subsequent directory sync failed.
      const latest = (await listPool({ root })).find(row => row.email === account.email);
      if (latest?.generation === account.generation && latest.revision > reserved.expected.revision &&
          latest.refreshToken && matchesRegistration(latest, registeredClient())) return latest;
      throw new Error(err?.message === CONNECTION_FAILED ? CONNECTION_FAILED : REAUTHORIZE);
    }
  });
}

export async function removePool(email, { root = poolDir() } = {}) {
  return transaction(root, async (rows, commit) => {
    const i = rows.findIndex(r => r.email === String(email).trim().toLowerCase());
    if (i >= 0) {
      rows.splice(i, 1);
      await commit();
    }
    return { removed: Number(i >= 0), total: rows.length };
  });
}
