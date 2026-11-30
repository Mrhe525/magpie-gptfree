import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkWebImageQuota, createPythonWorkerPool } from "../lib/chatgpt-web-image.mjs";
import { runQuotaSweep, startQuotaSweep } from "../lib/quota-sweep.mjs";

const workerPath = fileURLToPath(new URL("./fixtures/scheduler-worker.py", import.meta.url));
function fixture(t, options) {
  const pool = createPythonWorkerPool({ python: () => "python3", workerPath, ...options });
  t.after(() => pool.destroyAll());
  return pool;
}

test("single worker hands released slot to highest ready class, FIFO within class", async (t) => {
  const previous = process.env.MAGPIE_GPTFREE_MAX_WORKERS;
  process.env.MAGPIE_GPTFREE_MAX_WORKERS = "1";
  let pool;
  try {
    pool = fixture(t, {});
  } finally {
    if (previous === undefined) delete process.env.MAGPIE_GPTFREE_MAX_WORKERS;
    else process.env.MAGPIE_GPTFREE_MAX_WORKERS = previous;
  }
  assert.equal(pool.stats().maxWorkers, 1);
  const sources = ["sweep", "sweep", "manual", "foreground", "manual", "foreground", "sweep"];
  const jobs = sources.map((source, id) => pool.run({ id }, { source }));
  const cancel = new AbortController();
  const canceled = pool.run({ id: "canceled" }, { signal: cancel.signal });
  cancel.abort();
  await assert.rejects(canceled, { name: "AbortError" });
  assert.deepEqual(pool.stats().waiting, { foreground: 2, manual: 2, sweep: 2 });
  const results = (await Promise.all(jobs)).sort((a, b) => a.sequence - b.sequence);
  assert.deepEqual(results.map(r => r.id), [0, 3, 5, 2, 4, 1, 6]);
  assert.equal((await pool.run({})).sequence, 8);
  assert.equal(pool.stats().idleCount, 1);
});

test("one sweep runs and a foreground slot stays available during mixed checks", async (t) => {
  const pool = fixture(t, { maxWorkers: 4 });
  const jobs = ["sweep", "sweep", "manual", "manual", "manual"].map(source => pool.run({}, { source }));
  assert.deepEqual(pool.stats().active, { foreground: 0, manual: 2, sweep: 1 });
  jobs.push(pool.run({}));
  assert.deepEqual(pool.stats().active, { foreground: 1, manual: 2, sweep: 1 });
  assert.equal(pool.stats().waitingCount, 2);
  await Promise.all(jobs);
  assert.equal(pool.stats().waitingCount, 0);
  assert.equal(pool.stats().idleCount, 4);
});

test("failed startup, recycling and serialization failure release permits", async (t) => {
  let starts = 0;
  const pool = fixture(t, { maxWorkers: 1, maxJobsPerWorker: 1, python() {
    if (!starts++) throw new Error("fixture startup failure");
    return "python3";
  } });
  const failed = pool.run({}, { source: "sweep" });
  const invalid = pool.run({ id: 2n });
  const next = pool.run({ id: "last" }, { source: "sweep" });
  await assert.rejects(failed, /fixture startup failure/);
  await assert.rejects(invalid, TypeError);
  assert.equal((await next).id, "last");
  assert.deepEqual(pool.stats().active, { foreground: 0, manual: 0, sweep: 0 });
});

test("aborting or timing out an active sweep releases its permit", async (t) => {
  for (const ending of ["abort", "timeout"]) {
    const pool = fixture(t, { maxWorkers: 2 });
    const controller = new AbortController();
    const running = pool.run({ delayMs: 2000 }, {
      source: "sweep", signal: controller.signal, timeout: ending === "timeout" ? 25 : 5000,
    });
    const next = pool.run({ id: "next" }, { source: "sweep" });
    // A foreground reply confirms the scheduled requests have reached the workers.
    await pool.run({});
    if (ending === "abort") {
      controller.abort();
      await assert.rejects(running, { name: "AbortError" });
    } else {
      assert.equal((await running).error_code, "worker_timeout");
    }
    assert.equal((await next).id, "next");
    assert.equal(pool.stats().active.sweep, 0);
  }
});

test("simultaneous sweep triggers share the controller's single admission slot", async () => {
  let probes = 0;
  const sweep = startQuotaSweep({
    readSettings: async () => ({ sweep: { enabled: true, intervalMinutes: 0 } }),
    poolRead: async () => [{ email: "fixture@example.invalid" }],
    probe: async () => { probes++; return { ok: true }; },
    record: () => {}, setTimer: () => ({}), clearTimer: () => {},
  });
  try {
    const [first, second] = await Promise.all([sweep.runNow(), sweep.runRecovery()]);
    assert.equal(first.checked, 1);
    assert.equal(second.aborted, true);
    assert.equal(probes, 1);
  } finally {
    sweep.stop();
  }
});

test("read-only quota wrappers pass source outside the worker payload", async () => {
  for (const options of [{}, { source: "sweep" }]) {
    await checkWebImageQuota({ ...options, accessToken: "fixture", runWorker(payload, scheduling) {
      assert.equal(scheduling.source, options.source ?? "manual");
      assert.equal(payload.action, "check_image_quota");
      assert.equal(payload.source, undefined);
    } });
  }
  const result = await runQuotaSweep({ poolRead: () => [{ email: "fixture@example.invalid" }],
    record: () => {}, probe: async (_, options) => ({ ok: options.source === "sweep" }) });
  assert.equal(result.ok, 1);
});
