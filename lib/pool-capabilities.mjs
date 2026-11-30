import { createHash } from "node:crypto";

const accounts = new Map();
const pending = () => ({ status: "pending", checkedAt: null, models: {}, denials: 0 });

export function forgetCapabilities(email) {
  accounts.delete(String(email).trim().toLowerCase());
}

export function isCurrentEvidence(account, evidence) {
  return accounts.get(String(account.email).trim().toLowerCase())?.evidence === evidence;
}

export function currentImageObservation(account) {
  const entry = accounts.get(String(account.email).trim().toLowerCase());
  if (entry?.generation !== credentialVersion(account)) return null;
  return { generation: entry.generation, channel: entry.evidence.webImage };
}

function credentialVersion(account) {
  return createHash("sha256").update(account.accessToken || "").digest("hex");
}

export function accountCapabilities(account) {
  const key = String(account.email).trim().toLowerCase();
  const generation = credentialVersion(account);
  let entry = accounts.get(key);
  if (entry?.generation !== generation) {
    entry = { generation, evidence: { codex: pending(), webText: pending(), webImage: pending() } };
    accounts.set(key, entry);
  }
  return entry;
}

// Capture the channel before async work. Late responses then update only the
// generation that sent the request, even after replacement or deletion.
export function beginObservation(channel) {
  const denials = channel.denials;
  return (status, models = {}, replace = false) => {
    if (status === 401 || status === 403) {
      channel.denials++;
      channel.status = "rejected";
      channel.models = {};
      delete channel.available;
      delete channel.requestable;
    } else if (denials === channel.denials && status >= 200 && status < 300 && Object.keys(models).length) {
      channel.status = "verified";
      channel.models = replace ? models : { ...channel.models, ...models };
    } else return false;
    channel.checkedAt = new Date().toISOString();
    return true;
  };
}
