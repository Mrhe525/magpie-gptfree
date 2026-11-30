import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm, readdir, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspectEnvironment } from '../lib/diagnostics.mjs';
import { upsertPool } from '../lib/pool-vault.mjs';
import { createGuiService } from '../lib/gui-service.mjs';
import { Readable } from 'node:stream';
import vm from 'node:vm';
import { buildImageModelCatalog } from '../lib/chatgpt-web-image.mjs';

test('catalog labels all webpage-selected 2.6 model aliases', () => {
  const catalog = buildImageModelCatalog();
  for (const id of ['gpt-image-2.6','gpt-image-2.6-flare','gpt-image-2.6-sunburst']) {
    assert.match(catalog[id].name, /网页自动选择/);
    assert.equal(catalog[id].id, id);
  }
});

async function snapshot(path) {
  const s = await stat(path);
  const entries = s.isDirectory() ? await readdir(path) : [];
  return [s.mode, s.mtimeMs, ...await Promise.all(entries.map(async name => [name, await snapshot(join(path, name))]))];
}

test('sidebar control runs guarded diagnostics route and exports allowlisted results offline', async t => {
  const root = await mkdtemp(join(tmpdir(), 'inspection-'));
  t.after(() => rm(root, {recursive:true, force:true}));
  let probes = 0, probeCall;
  const forbidden = () => assert.fail('unexpected operational call');
  const diagnostics = network => inspectEnvironment({ root, pythonPaths:[join(root, 'python')], network,
    probe: async (url, opts) => {
      probes++;
      probeCall = {url, opts};
      throw Error(root);
    } });
  const service = createGuiService({diagnostics, poolRead:forbidden, batch:forbidden, runWorker:forbidden, sessionFile:false});
  service.server.address = () => ({ port:37986 });
  const request = (path, options={}) => new Promise(resolve => {
    const req = Readable.from(options.body ? [Buffer.from(options.body)] : []);
    Object.assign(req, {url:'/'+path, method:options.method || 'GET', headers:{host:'127.0.0.1:37986',origin:'null', ...Object.fromEntries(new Headers(options.headers))}});
    let status;
    service.server.emit('request', req, {setHeader(){}, writeHead(code){status=code;}, end(body){resolve({status,ok:status===200,text:()=>String(body),json:()=>JSON.parse(body)});}});
  });
  const html = (await request('ui')).text();
  const session = html.match(/name="gptfree-session" content="([^"]+)/)[1];
  assert.match(html, /检查运行环境/);
  assert.equal((await request('api/diagnostics', {method:'POST', body:'{}'})).status, 403);
  const ids = new Map([...html.matchAll(/id="([^"]+)"/g)].map(([,id]) => [id, {}]));
  const document = {getElementById:id=>ids.get(id), querySelector:()=>({content:session})};
  const script = (await request('assets/diagnostics.js')).text();
  let copy, report;
  vm.runInNewContext(script, {document,navigator:{clipboard:{writeText:text=>{copy=text;}}},fetch:async (...args)=>{
    const res = await request(...args);
    report = res.json();
    return res;
  }});
  const run = () => ids.get('runDiagnostics').onclick();
  let before = await snapshot(root);
  await run();
  assert.deepEqual(await snapshot(root), before);
  assert.equal(probes, 0);
  const reasons = () => report.checks.map(c=>c.reasonCode);
  assert.ok(reasons().includes('python_missing') && reasons().includes('vault_new'));
  await mkdir(join(root,'pool.enc.json'));
  const bin = join(root,'python-venv', process.platform==='win32'?'Scripts':'bin');
  await mkdir(bin,{recursive:true});
  await writeFile(join(bin,process.platform==='win32'?'python.exe':'python'),'',{mode:0o755});
  await writeFile(join(root,'python'),'',{mode:0o755});
  before = await snapshot(root);
  ids.get('diagnosticNetwork').checked = true;
  await run();
  assert.deepEqual(await snapshot(root), before);
  assert.equal(probes, 1);
  assert.equal(probeCall.url, 'https://chatgpt.com/');
  assert.equal(probeCall.opts.method, 'HEAD');
  assert.equal(probeCall.opts.redirect, 'manual');
  assert.equal(probeCall.opts.credentials, 'omit');
  assert.equal(probeCall.opts.headers, undefined);
  for (const code of ['python_found','dependency_missing','vault_unreadable','network_failed']) assert.ok(reasons().includes(code), code);
  assert.match(ids.get('diagnosticResults').textContent, /网络/);
  await ids.get('copyDiagnostics').onclick();
  const exported = JSON.parse(copy);
  assert.deepEqual(Object.keys(exported).sort(), ['checks','version']);
  assert.doesNotMatch(copy, new RegExp(root));
  for (const row of exported.checks) assert.deepEqual(Object.keys(row).sort(), ['component','elapsedMs','nextStep','reasonCode','status']);

  await rm(join(root,'pool.enc.json'), {recursive:true});
  await writeFile(join(root,'pool.enc.json'), 'private fixture content');
  const library = process.platform === 'win32' ? ['Lib'] : ['lib','python3.12'];
  const pkg = join(root,'python-venv', ...library,'site-packages','curl_cffi');
  await mkdir(pkg, {recursive:true});
  await writeFile(join(pkg,'__init__.py'), 'raise RuntimeError()');
  before = await snapshot(root);
  ids.get('diagnosticNetwork').checked = false;
  await run();
  assert.deepEqual(await snapshot(root), before);
  assert.equal(probes, 1);
  assert.deepEqual(reasons(), ['python_found','venv_found','dependency_found','vault_unreadable','gui_ready']);
  assert.equal((await readdir(root)).includes('master.key'), false);
  await ids.get('copyDiagnostics').onclick();
  assert.doesNotMatch(copy, /private fixture content/);
});

test('diagnostics authenticate a saved vault without exposing credential data or changing its files', async t => {
  const root = await mkdtemp(join(tmpdir(), 'inspection-vault-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  await upsertPool({ email: 'owner@example.invalid', password: 'fixture-password', totp: '', accessToken: 'fixture-token' }, { root });
  const before = await snapshot(root);
  const result = await inspectEnvironment({ root, pythonPaths: [] });
  assert.deepEqual(await snapshot(root), before);
  assert.equal(result.checks.find(row => row.component === 'vault').reasonCode, 'vault_readable');
  assert.doesNotMatch(JSON.stringify(result), /owner@example|fixture-password|fixture-token/);
  await writeFile(join(root, 'master.key'), Buffer.alloc(32));
  const invalid = await inspectEnvironment({ root, pythonPaths: [] });
  assert.equal(invalid.checks.find(row => row.component === 'vault').reasonCode, 'vault_unreadable');
});
