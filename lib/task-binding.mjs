import { createHash } from 'node:crypto';
import { accountSlotTag } from './pool-connection.mjs';

// A deleted and reimported address must never inherit a prior item's retries.
// Older vault entries have no generation. Bind them to the exact credential
// version that originally started the task, inside the encrypted manifest.
export function taskAccountBinding(account) {
  const identity = account.generation || createHash('sha256')
    .update(`${account.updatedAt || ''}\0${account.accessToken || ''}`).digest('hex');
  return `${accountSlotTag(account.email)}/${identity}`;
}
