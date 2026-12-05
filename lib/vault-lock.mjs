import { mkdir, readdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";

const TRANSIENT_FS_ERRORS = new Set(["EPERM", "EBUSY", "EACCES"]);

async function retryFs(fn, attempts = 8) {
  for (let i = 0; ; i++) {
    try {
      return await fn();
    } catch (err) {
      if (!TRANSIENT_FS_ERRORS.has(err?.code) || i >= attempts - 1) throw err;
      await delay(10 * (i + 1));
    }
  }
}

// Local filesystem bakery lock. Each contender owns a unique directory. A missing
// ticket means it is choosing a number. Ties are ordered by directory name.
// No lease expires underneath a paused writer. Dead processes own no live ticket.
export async function withVaultLock(root, name, work) {
  await mkdir(root, { recursive: true, mode: 0o700 });
  const prefix = `.lock-${name}-`;
  const id = `${prefix}${process.pid}-${randomUUID()}`;
  const own = join(root, id);
  async function contenders() {
    const entries = (await readdir(root)).filter(entry => entry.startsWith(prefix) && entry !== id);
    const tickets = [];
    for (const entry of entries) {
      const dir = join(root, entry);
      const pid = Number(entry.slice(prefix.length).split("-")[0]);
      try { process.kill(pid, 0); } catch (err) {
        if (err.code === "ESRCH") {
          await rm(dir, { recursive: true, force: true }).catch(() => {});
          continue;
        }
        if (err.code !== "EPERM") throw err;
      }
      let number = 0;
      try { number = Number(await retryFs(() => readFile(join(dir, "ticket"), "utf8"))); }
      catch (err) { if (err.code !== "ENOENT") throw err; }
      tickets.push({ entry, number });
    }
    return tickets;
  }
  await mkdir(own, { mode: 0o700 });
  try {
    const others = await contenders();
    const ticket = 1 + Math.max(0, ...others.map(other => other.number));
    await retryFs(() => writeFile(join(own, "next"), String(ticket), { mode: 0o600 }));
    await retryFs(() => rename(join(own, "next"), join(own, "ticket")));
    const deadline = Date.now() + 90_000;
    while ((await contenders()).some(other => other.number < ticket ||
      (other.number === ticket && other.entry < id))) {
      if (Date.now() >= deadline) throw new Error("本地号池繁忙，请重试");
      await delay(20);
    }
    return await work();
  } finally { await retryFs(() => rm(own, { recursive: true, force: true })).catch(() => {}); }
}
