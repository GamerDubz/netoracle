// The program and the WASM must say the same about every fixture and example. First: bash build.sh
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { initSync, verify, diff, render, spec, trace } from '../web/netoracle.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const exe = root + 'target/release/netoracle' + (process.platform === 'win32' ? '.exe' : '');
initSync({ module: readFileSync(root + 'web/netoracle_bg.wasm') });
const dir = root + 'target/web-test/';
rmSync(dir, { recursive: true, force: true });
mkdirSync(dir, { recursive: true });

function native(...args) {
  const r = spawnSync(exe, args, { cwd: dir, encoding: 'utf8', maxBuffer: 1 << 28 });
  if (r.status !== 0) throw new Error(r.stderr.trim());
  return r.stdout;
}
const run = f => { try { return f(); } catch (e) { return 'error: ' + (e.message ?? e); } };
let n = 0;
function same(what, a, b) {
  assert.equal(run(a).trim(), run(b).trim(), what);
  n++;
}
// Files that a net-pipe text pulls in by name are not given on the command line.
const main = files => Object.keys(files).filter(f => !Object.entries(files).some(([o, t]) => o.endsWith('.net') && t.split('\n').some(l => l.trim().split(/\s+/).at(-1) === f)));

const cases = readdirSync(root + 'fixtures').filter(f => f.endsWith('.txt')).map(f => [f, readFileSync(root + 'fixtures/' + f, 'utf8')]);
cases.push(...readdirSync(root + 'examples').filter(f => f.endsWith('.net')).map(f => [f, `-- ${f} --\n` + readFileSync(root + 'examples/' + f, 'utf8')]));
for (const [name, text] of cases) {
  const files = {};
  for (const part of text.replaceAll('\r\n', '\n').split(/^-- /m).slice(1)) {
    const [head, body] = part.split(/ --\n([^]*)/);
    if (head !== 'want') writeFileSync(dir + head, files[head] = body);
  }
  // The WASM takes the files of an object in the order of their names.
  const names = main(files).sort();
  const old = names.filter(f => f.startsWith('old.'));
  if (old.length) {
    const [a, b] = [names.filter(f => !f.startsWith('new.')), names.filter(f => !f.startsWith('old.'))];
    const pick = l => JSON.stringify(Object.fromEntries(l.map(f => [f, files[f]])));
    same(name, () => native('diff', '--json', a.join(','), b.join(',')), () => diff(pick(a), pick(b)));
    same(name, () => native('render', '--diff', a.join(','), b.join(',')), () => render(pick(b), pick(a), true));
  } else {
    same(name, () => native('eval', '--json', ...names), () => verify(JSON.stringify(files)));
    same(name, () => native('render', ...names), () => render(JSON.stringify(files), undefined, true));
  }
}
const office = readFileSync(root + 'examples/office.net', 'utf8'), packets = 'tcp 10.0.1.50 10.0.2.20 5432\ntcp 198.51.100.7 203.0.113.2 443\n# a comment\nudp 10.0.1.50 10.0.2.20 53\n';
writeFileSync(dir + 'office.net', office);
writeFileSync(dir + 'packets', packets);
same('trace', () => native('trace', '--json', 'office.net', '--packet', '@packets'), () => trace(office, packets));
same('trace', () => native('trace', 'office.net', '--packet', 'tcp 10.0.1.50 10.0.2.20 x'), () => trace(office, 'tcp 10.0.1.50 10.0.2.20 x'));
same('spec', () => native('spec'), spec);
rmSync(dir, { recursive: true, force: true });
console.log(`WASM: ${n} answers are the same as the program's`);
