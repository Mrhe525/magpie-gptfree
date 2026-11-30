export const BORROWED_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann";
export const REAUTHORIZE = "请重新授权";
export const CONNECTION_FAILED = "连接失败，可重试";

export function registeredClient() {
  const clientId = process.env.MAGPIE_GPTFREE_OAUTH_CLIENT_ID;
  const redirectUri = process.env.MAGPIE_GPTFREE_OAUTH_REDIRECT_URI;
  if (clientId === undefined && redirectUri === undefined) return null;
  let url;
  try { url = new URL(redirectUri); } catch {}
  if (!clientId || !/^[\x21-\x7e]+$/.test(clientId) || clientId === BORROWED_CLIENT_ID ||
      url?.protocol !== "http:" || !["localhost", "127.0.0.1"].includes(url.hostname) ||
      url.username || url.password || url.search || url.hash || url.href !== redirectUri ||
      url.port === "0" || url.pathname === "/cancel") {
    throw new Error("OAuth 客户端或本机回调地址配置无效");
  }
  return { clientId, redirectUri };
}

export function poolAuthType(row) {
  if (row?.authType === "oauth" || row?.authType === "http") return row.authType;
  return row?.password ? "http" : "oauth";
}

export function matchesRegistration(row, registration) {
  return Boolean(registration && row?.oauthSource === "registered-browser-pkce" && row.oauthClientId === registration.clientId &&
    row.oauthRedirectUri === registration.redirectUri && row.authType === "oauth" && !row.password);
}
