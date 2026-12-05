/**
 * Passphrase-encrypted portable backup/restore for GPT号池.
 *
 * Uses scrypt (N=16384, r=8, p=1) + AES-256-GCM to bundle vault accounts,
 * encrypted proxy settings, and pool settings without writing plaintext to disk.
 */
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";

const FORMAT_ID = "magpie-gptfree-backup";
const FORMAT_VERSION = 1;
const MIN_PASSPHRASE_LEN = 8;
const MAX_BACKUP_BYTES = 4 * 1024 * 1024;
const MAX_ACCOUNTS = 1000;

function deriveKey(passphrase, salt) {
  return scryptSync(String(passphrase), salt, 32, { N: 16384, r: 8, p: 1 });
}

export function validateBackupPassphrase(passphrase) {
  const s = typeof passphrase === "string" ? passphrase : "";
  if (s.length < MIN_PASSPHRASE_LEN) {
    return { error: `备份口令至少需要 ${MIN_PASSPHRASE_LEN} 个字符` };
  }
  if (s.length > 256) {
    return { error: "备份口令过长（最多 256 个字符）" };
  }
  return { ok: true, passphrase: s };
}

export function exportEncryptedBackup({ accounts = [], proxyVault = null, settings = null, passphrase } = {}) {
  const check = validateBackupPassphrase(passphrase);
  if (check.error) throw Object.assign(new Error(check.error), { status: 400 });
  const safeAccounts = (Array.isArray(accounts) ? accounts : [])
    .filter((row) => row && typeof row.email === "string" && row.email.includes("@") && typeof row.accessToken === "string" && row.accessToken)
    .slice(0, MAX_ACCOUNTS)
    .map((row) => ({
      email: row.email.trim().toLowerCase(),
      password: typeof row.password === "string" ? row.password : "",
      totp: typeof row.totp === "string" ? row.totp : "",
      accessToken: row.accessToken,
      ...(typeof row.refreshToken === "string" && row.refreshToken ? { refreshToken: row.refreshToken } : {}),
      ...(typeof row.updatedAt === "string" ? { updatedAt: row.updatedAt } : {}),
    }));
  const payload = {
    exportedAt: new Date().toISOString(),
    accounts: safeAccounts,
    proxyVault: proxyVault && typeof proxyVault === "object" ? {
      defaultProxy: typeof proxyVault.defaultProxy === "string" ? proxyVault.defaultProxy : "",
      proxyPool: Array.isArray(proxyVault.proxyPool) ? proxyVault.proxyPool.filter((x) => typeof x === "string") : [],
      stickyBySlot: proxyVault.stickyBySlot !== false,
    } : null,
    settings: settings && typeof settings === "object" ? settings : null,
  };
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = deriveKey(check.passphrase, salt);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
  return JSON.stringify({
    format: FORMAT_ID,
    version: FORMAT_VERSION,
    kdf: "scrypt",
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: ct.toString("base64"),
  }, null, 2);
}

export function parseEncryptedBackup(rawBackup, passphrase) {
  const check = validateBackupPassphrase(passphrase);
  if (check.error) throw Object.assign(new Error(check.error), { status: 400 });
  const raw = typeof rawBackup === "string" ? rawBackup : JSON.stringify(rawBackup || "");
  if (!raw || Buffer.byteLength(raw, "utf8") > MAX_BACKUP_BYTES) {
    throw Object.assign(new Error("备份文件为空或超过 4 MiB 限制"), { status: 400 });
  }
  let envelope;
  try {
    envelope = typeof rawBackup === "object" && rawBackup !== null ? rawBackup : JSON.parse(raw);
  } catch {
    throw Object.assign(new Error("备份文件不是有效的 JSON"), { status: 400 });
  }
  if (
    envelope?.format !== FORMAT_ID ||
    envelope?.version !== FORMAT_VERSION ||
    envelope?.kdf !== "scrypt" ||
    typeof envelope?.salt !== "string" ||
    typeof envelope?.iv !== "string" ||
    typeof envelope?.tag !== "string" ||
    typeof envelope?.data !== "string"
  ) {
    throw Object.assign(new Error("不是合法的 GPT号池 加密备份文件"), { status: 400 });
  }
  let parsed;
  try {
    const salt = Buffer.from(envelope.salt, "base64");
    const iv = Buffer.from(envelope.iv, "base64");
    const tag = Buffer.from(envelope.tag, "base64");
    const data = Buffer.from(envelope.data, "base64");
    if (salt.length !== 16 || iv.length !== 12 || tag.length !== 16) throw new Error("bad params");
    const key = deriveKey(check.passphrase, salt);
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
    parsed = JSON.parse(plain);
  } catch {
    throw Object.assign(new Error("备份解密失败：口令错误或备份文件已损坏"), { status: 400 });
  }
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.accounts) || parsed.accounts.length > MAX_ACCOUNTS) {
    throw Object.assign(new Error("备份内容结构无效"), { status: 400 });
  }
  const accounts = parsed.accounts
    .filter((row) => row && typeof row.email === "string" && row.email.includes("@") && typeof row.accessToken === "string" && row.accessToken)
    .map((row) => ({
      email: row.email.trim().toLowerCase(),
      password: typeof row.password === "string" ? row.password : "",
      totp: typeof row.totp === "string" ? row.totp : "",
      accessToken: row.accessToken,
    }));
  return {
    exportedAt: typeof parsed.exportedAt === "string" ? parsed.exportedAt : null,
    accounts,
    proxyVault: parsed.proxyVault && typeof parsed.proxyVault === "object" ? parsed.proxyVault : null,
    settings: parsed.settings && typeof parsed.settings === "object" ? parsed.settings : null,
  };
}
