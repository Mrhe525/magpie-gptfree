import { createTaskStore } from '../../lib/task-store.mjs';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { once } from 'node:events';

const [root, mode, taskId, revision] = process.argv.slice(2);
const store = createTaskStore({ root });
if (mode === 'produce') {
  const id = await store.start({ kind: 'image', requested: 2 });
  await store.updateItem(id, 0, { state: 'running' });
  await store.updateItem(id, 1, { state: 'running' });
  const path = join(root, 'tasks', id, 'manifest.json');
  const before = await readFile(path);
  await store.updateItem(id, 0, { state: 'success', image: { b64_json: 'YQ==', media_type: 'image/png' } });
  await writeFile(path, before);
  process.send(id);
} else if (mode === 'duplicate') {
  process.send(await store.act(taskId, 0, 'retry', { revision: Number(revision) }));
} else {
  const gate = once(process, 'message');
  process.send('ready');
  await gate;
  await store.updateItem(taskId, 1, { state: 'success' });
}
store.close();
process.disconnect();
