import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { readdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

function birth(pid) {
  if (process.platform !== 'linux') return '';
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
    return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]; // field 22, starttime
  } catch { return ''; }
}
export const processOwner = `${process.pid}-${birth(process.pid)}`;
export function alive(owner) {
  const [rawPid, start] = owner.split('-');
  const pid = Number(rawPid);
  const current = start && birth(pid);
  if (current && current !== start) return false;
  try { process.kill(pid, 0); return true; }
  catch (error) { return error.code !== 'ESRCH'; }
}

const TRANSIENT_FS_CODES = new Set(['EPERM', 'EBUSY', 'EACCES']);
async function retryFs(op, attempts = 8) {
  for (let i = 0; ; i++) {
    try { return await op(); }
    catch (error) {
      if (i >= attempts - 1 || !TRANSIENT_FS_CODES.has(error?.code)) throw error;
      await delay(10 * (i + 1));
    }
  }
}

// Lamport bakery tickets on a local filesystem. Each writer owns a unique
// filename, so removing a dead participant can never unlink a successor's lock.
export async function withTaskLock(directory, id, work) {
  const prefix = `${id}.`;
  const name = `${prefix}${processOwner}.${randomUUID()}`;
  const path = join(directory, name);
  const temporary = join(directory, `.${name}`);
  async function tickets() {
    const result = [];
    for (const other of await readdir(directory)) {
      if (!other.startsWith(prefix)) continue;
      const file = join(directory, other);
      if (!alive(other.split('.')[1])) {
        await rm(file, { force: true }).catch(() => {});
        continue;
      }
      try { result.push([other, Number(await retryFs(() => readFile(file, 'utf8'), 4))]); }
      catch (error) { if (error.code !== 'ENOENT' && !TRANSIENT_FS_CODES.has(error.code)) throw error; }
    }
    return result;
  }
  await writeFile(path, '', { flag: 'wx', mode: 0o600 });
  try {
    const number = (await tickets()).reduce((max, [, n]) => Math.max(max, n), 0) + 1;
    await writeFile(temporary, String(number), { mode: 0o600 });
    await retryFs(() => rename(temporary, path));
    while ((await tickets()).some(([other, n]) => n < number || (n === number && other < name))) {
      await delay(8);
    }
    return await work();
  } finally {
    await rm(path, { force: true }).catch(() => {});
    await rm(temporary, { force: true }).catch(() => {});
  }
}
