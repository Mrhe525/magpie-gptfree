import { readFile } from "node:fs/promises";
import { parseAccounts, safeAccountName, validateProxyUrl } from "./credentials.mjs";
import { loginHTTPAccount } from "./dsh-http-auth.mjs";
import { probeAccountImageQuota, verifyAccessToken } from "./codex-pool.mjs";
import { accountSlotTag, formatAccountSlotLabel } from "./pool-connection.mjs";
import { readSettings } from "./pool-settings.mjs";
import { defaultStatsFile } from "./pool-stats.mjs";
import { readProxyVault, resolveVaultAccountProxy } from "./proxy-vault.mjs";
import { upsertPool } from "./pool-vault.mjs";

/**
 * DSH-style HTTP authentication with a separate Magpie token pool.
 * No Codex CLI command, no browser launch, no DSH service dependency.
 */
export async function runBatch({
  file, consent = false, dryRun = false, proxy = "", skipInvalid = false,
  mode = "pool", concurrency = 1, resolveProxy = null, onProgress = () => {}, signal,
  read = readFile, login = loginHTTPAccount,
  verifyToken = verifyAccessToken, savePool = upsertPool,
  checkQuota, statsFile, statsStore,
} = {}) {
  if (!file || typeof file !== "string") throw new Error("请指定 TXT 文件的完整路径");
  if (mode !== "pool") throw new Error("已移除 Codex CLI 原生导入，请使用 GPT号池");
  const raw = await read(file, "utf8");
  const parsed = parseAccounts(raw);
  if (dryRun) {
    return {
      total: parsed.accounts.length, duplicates: parsed.duplicates,
      invalid: parsed.errors, added: 0, failed: [], mode,
      ready: parsed.accounts.map((a) => ({
        line: a.line, email: safeAccountName(a.email),
        has2FA: !!a.totp, kind: a.kind,
        tokenState: a.kind === "access_token" ? a.tokenState : undefined,
      })),
    };
  }
  if (!consent) throw new Error("导入真实账号前必须确认账号的使用授权");
  if (!parsed.accounts.length) throw new Error("TXT 中没有有效账号");
  if (parsed.errors.length && !skipInvalid) throw new Error("账号列表存在格式错误，请先检查导入预览");
  const proxyCheck = validateProxyUrl(proxy);
  if (proxyCheck.error) throw new Error(proxyCheck.error);
  const safeProxy = proxyCheck.proxy;

  let effectiveResolveProxy = typeof resolveProxy === "function" ? resolveProxy : null;
  if (!effectiveResolveProxy && !safeProxy && savePool === upsertPool) {
    const [settings, proxyVault] = await Promise.all([
      readSettings().catch(() => null),
      readProxyVault().catch(() => null),
    ]);
    if (proxyVault?.defaultProxy || proxyVault?.proxyPool?.length || settings?.proxy?.defaultProxy || settings?.proxy?.proxyPool?.length) {
      effectiveResolveProxy = (acc) => resolveVaultAccountProxy(proxyVault, settings, acc?.email, "");
    }
  }
  const proxyForAccount = (acc) => safeProxy || (effectiveResolveProxy ? (effectiveResolveProxy(acc) || "") : "");

  const quotaChecker = checkQuota !== undefined
    ? checkQuota
    : (savePool === upsertPool && verifyToken === verifyAccessToken && login === loginHTTPAccount
      ? probeAccountImageQuota
      : null);
  const quotaTarget = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (savePool === upsertPool ? { statsFile: defaultStatsFile() } : { statsFile: null });
  const result = {
    total: parsed.accounts.length, added: 0, reused: 0,
    mode, failed: [], duplicates: parsed.duplicates,
    invalid: skipInvalid ? parsed.errors.slice(0, 100).map(({ line, reason }) => ({ line, reason })) : [],
    formats: { standard: 0, mail_link: 0, access_token: 0 },
    tokenNeedsOAuth: 0,
  };

  async function processAccount(account) {
    if (signal?.aborted) throw new Error("批量导入已取消");
    result.formats[account.kind]++;
    const safe = { email: safeAccountName(account.email), line: account.line };
    const slotMeta = { slotTag: accountSlotTag(account.email), accountLabel: formatAccountSlotLabel(account.email) };
    const accountProxy = proxyForAccount(account);
    if (account.kind === "mail_link") {
      // Additional mailbox URL is format metadata, not fetched by the importer.
      onProgress({ state: "mail_link_ignored", ...safe });
    }
    try {
      if (account.kind === "access_token") {
        if (account.tokenState === "unexpired_unverified") {
          const probe = await verifyToken(account.accessToken, {
            expectedEmail: account.email, signal, ...(accountProxy ? { proxy: accountProxy } : {}),
          });
          if (probe.accepted) {
            const savedRecord = {
              email: account.email, password: account.password,
              totp: account.totp, accessToken: account.accessToken,
            };
            await savePool(savedRecord);
            result.added++;
            result.reused++;
            onProgress({ state: "token_reused", ...safe, ...slotMeta });
            if (typeof quotaChecker === "function") {
              await quotaChecker(savedRecord, {
                proxy: accountProxy, signal, ...quotaTarget, reauthenticate: null,
              }).catch(() => {});
            }
            return;
          }
        }
        result.tokenNeedsOAuth++;
        onProgress({
          state: account.tokenState === "expired" ? "token_expired" : "token_needs_oauth",
          ...safe,
        });
      }
      onProgress({ state: "authorizing", ...safe });
      // DSH Platform HTTP OAuth login, not Codex CLI PKCE or Playwright.
      const { tokens } = await login(account, { signal, proxy: accountProxy });
      // Platform and Codex tokens are not automatically interchangeable.
      // Only a live Codex model response is sufficient for admission.
      const probe = await verifyToken(tokens.access, {
        expectedEmail: account.email, signal, ...(accountProxy ? { proxy: accountProxy } : {}),
      });
      if (!probe.accepted) throw new Error("DSH HTTP 登录成功，但 Platform Token 未通过 Magpie 模型访问验证");
      const savedRecord = {
        email: account.email, password: account.password,
        totp: account.totp, accessToken: tokens.access,
      };
      await savePool(savedRecord);
      result.added++;
      onProgress({ state: "added", ...safe, ...slotMeta });
      if (typeof quotaChecker === "function") {
        await quotaChecker(savedRecord, {
          proxy: accountProxy, signal, ...quotaTarget, reauthenticate: null,
        }).catch(() => {});
      }
    } catch (err) {
      if (signal?.aborted) throw new Error("批量导入已取消");
      // Do not relay arbitrary upstream exceptions that may contain auth data.
      const message = String(err?.message || "");
      const known = /DSH HTTP|Platform Token|没有返回可用|未找到可用 Python|HTTP 登录|认证后端/.test(message);
      const reason = known ? message.slice(0, 180) :
        "后台 HTTP 授权失败；请检查账号、TOTP、网络或代理。不会自动打开登录网页";
      result.failed.push({ line: account.line, email: safeAccountName(account.email), reason });
      onProgress({ state: "failed", ...safe, reason });
    }
  }

  const maxWorkers = Math.max(1, Math.min(5, Math.trunc(Number(concurrency) || 1)));
  if (maxWorkers <= 1 || parsed.accounts.length <= 1) {
    for (const account of parsed.accounts) {
      await processAccount(account);
    }
  } else {
    let cursor = 0;
    let cancelErr = null;
    const workers = Array.from({ length: Math.min(maxWorkers, parsed.accounts.length) }, async () => {
      while (cursor < parsed.accounts.length && !cancelErr) {
        if (signal?.aborted) { cancelErr = new Error("批量导入已取消"); break; }
        const idx = cursor++;
        try {
          await processAccount(parsed.accounts[idx]);
        } catch (err) {
          cancelErr = err;
          break;
        }
      }
    });
    await Promise.all(workers);
    if (cancelErr) throw cancelErr;
  }
  return result;
}
