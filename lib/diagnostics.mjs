import { constants } from 'node:fs';
import { access, readdir, stat } from 'node:fs/promises';
import { delimiter, dirname, join } from 'node:path';
import { createRequire } from 'node:module';
import { inspectPoolVault, poolDir } from './pool-vault.mjs';
import { readSettings } from './pool-settings.mjs';
import { readProxyVault, resolveVaultAccountProxy } from './proxy-vault.mjs';

const { version } = createRequire(import.meta.url)('../package.json');
const windows = process.platform === 'win32';

function baseCandidates() {
  const override = process.env.MAGPIE_GPTFREE_PYTHON;
  if (override && dirname(override) !== '.') return [override];
  const names = override ? [override] : windows ? ['py.exe', 'python.exe'] : ['python3', 'python'];
  return (process.env.PATH || '').split(delimiter).filter(Boolean)
    .flatMap(dir => names.map(name => join(dir, name)));
}

async function regularFile(path, mode) {
  const info = await stat(path);
  if (!info.isFile() || (!windows && mode === constants.R_OK && !(info.mode & 0o444))) return false;
  await access(path, mode);
  return true;
}

async function found(paths, mode) {
  for (const path of paths) {
    try { if (await regularFile(path, mode)) return true; } catch { /* try next candidate */ }
  }
  return false;
}

async function packageFiles(venv) {
  if (windows) return [join(venv, 'Lib', 'site-packages', 'curl_cffi', '__init__.py')];
  const files = [];
  for (const name of ['lib', 'lib64']) {
    const lib = join(venv, name);
    try {
      for (const entry of await readdir(lib)) {
        if (/^python3\.\d+t?$/.test(entry)) files.push(join(lib, entry, 'site-packages', 'curl_cffi', '__init__.py'));
      }
    } catch { /* directory can be absent */ }
  }
  return files;
}

const outcomes = {
  python_found: ['ok', '已找到可执行文件。'],
  python_missing: ['warning', '请安装 Python 3 并检查可执行文件路径。'],
  venv_found: ['ok', '已找到插件虚拟环境解释器。'],
  venv_missing: ['warning', '请单独准备插件虚拟环境。'],
  dependency_found: ['ok', '已找到可读的 curl_cffi 包文件。'],
  dependency_missing: ['warning', '请在插件虚拟环境中单独安装或修复 curl_cffi。'],
  vault_new: ['info', '尚无本地账号库。如需使用，可从导入页创建。'],
  vault_readable: ['ok', '已校验加密库和本机密钥。'],
  vault_unreadable: ['warning', '请检查账号库、配套密钥和文件权限。'],
  gui_ready: ['ok', 'GUI 服务已响应。'],
  network_reachable: ['ok', '网络可达。账号能力尚未验证。'],
  network_failed: ['warning', '请检查网络连接和系统网络设置。账号能力尚未验证。'],
};

export async function inspectEnvironment({root = poolDir(), pythonPaths = baseCandidates(), network = false, probe = fetch} = {}) {
  const checks = [];
  async function check(component, inspect) {
    const start = performance.now();
    const reasonCode = await inspect();
    const [status, nextStep] = outcomes[reasonCode];
    checks.push({component, status, elapsedMs: Math.round(performance.now() - start), reasonCode, nextStep});
  }
  const venv = join(root, 'python-venv');
  const executable = windows ? join(venv, 'Scripts', 'python.exe') : join(venv, 'bin', 'python');
  await check('python', async () => await found(pythonPaths, constants.X_OK) ? 'python_found' : 'python_missing');
  await check('venv', async () => await found([executable], constants.X_OK) ? 'venv_found' : 'venv_missing');
  await check('curl_cffi', async () => await found(await packageFiles(venv), constants.R_OK) ? 'dependency_found' : 'dependency_missing');
  await check('vault', async () => `vault_${await inspectPoolVault({root})}`);
  await check('gui', () => 'gui_ready');
  if (network === true) await check('network', async () => {
    let proxy = '';
    if (typeof globalThis.Bun !== 'undefined') {
      try {
        const [vault, settings] = await Promise.all([
          readProxyVault({ root }).catch(() => null),
          readSettings({ file: join(root, 'pool-settings.json') }).catch(() => null),
        ]);
        proxy = resolveVaultAccountProxy(vault, settings, '', '');
      } catch {}
    }
    try {
      await probe('https://chatgpt.com/', {
        method: 'HEAD', redirect: 'manual', credentials: 'omit', signal: AbortSignal.timeout(4000),
        ...(proxy ? { proxy } : {}),
      });
      return 'network_reachable';
    } catch { return 'network_failed'; }
  });
  return {version, checks};
}
