// Syntax only. Never imports, evaluates or starts a checked product file.
import { readFile, lstat, realpath } from 'node:fs/promises';
import { resolve, sep, extname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { Script, SourceTextModule, createContext } from 'node:vm';
if (process.versions.node.split('.')[0] !== '22') throw Error('Use Node 22 for this source-check recipe');
if (typeof SourceTextModule !== 'function') throw Error('Run with --experimental-vm-modules');
const root = await realpath(process.argv[2] || '.');
const includeTools = process.argv.includes('--include-build-tools');
const manifest = JSON.parse(await readFile(new URL('../syntax-inputs.json', import.meta.url), 'utf8'));
if (manifest.version !== 1 || !Array.isArray(manifest.files)) throw Error('Invalid syntax manifest');
let checked = 0;
for (const entry of manifest.files) {
  if (entry.category === 'build-tools' && !includeTools) continue;
  if (!['source','build-tools'].includes(entry.category) || typeof entry.path !== 'string') throw Error('Invalid syntax entry');
  const path = resolve(root, entry.path);
  if (!path.startsWith(root + sep)) throw Error('Outside source root');
  const st = await lstat(path);
  if (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1 || await realpath(path) !== path) throw Error('Non-ordinary source path: ' + entry.path);
  if (st.size > 32 * 1024 * 1024) throw Error('Source file exceeds 32 MiB syntax budget: ' + entry.path);
  const bytes = await readFile(path);
  if (createHash('sha256').update(bytes).digest('hex') !== entry.sha256) throw Error('Source hash mismatch: ' + entry.path);
  const kind = extname(path);
  if (kind === '.mjs' || kind === '.cjs') {
    const result = spawnSync(process.execPath, ['--check', path], { encoding: 'utf8', timeout: 30000 });
    if (result.error || result.status !== 0) throw Error('Module syntax: ' + entry.path + '\n' + (result.stderr || result.error));
  } else if (kind === '.py') {
    const result = spawnSync('python3', ['-B', new URL('./parse-only.py', import.meta.url).pathname, path, 'python'], { encoding: 'utf8', timeout: 30000 });
    if (result.error || result.status !== 0) throw Error('Python syntax: ' + entry.path + '\n' + (result.stderr || result.error));
  } else if (kind === '.html') {
    const result = spawnSync('python3', ['-B', new URL('./parse-only.py', import.meta.url).pathname, path, 'html'], { encoding: 'utf8', timeout: 30000, maxBuffer: 32 * 1024 * 1024 });
    if (result.error || result.status !== 0) throw Error('HTML script extraction: ' + entry.path);
    for (const script of JSON.parse(result.stdout)) {
      if (script.type === 'module') new SourceTextModule(script.text, { context: createContext(Object.create(null)), identifier: entry.path });
      else new Script(script.text, { filename: entry.path });
    }
  } else throw Error('Unexpected syntax file type');
  checked++;
}
console.log(JSON.stringify({ PASS: true, checked, scope: 'syntax-only; no import/evaluation of product code; no runtime/build/authority claim' }));
