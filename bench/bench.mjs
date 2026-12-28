// Times the release program and the WASM on fixed inputs, and checks that no result has changed.
// node bench/bench.mjs [--runs N] [--save]
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { cpus, release, type } from 'node:os';
import { gzipSync } from 'node:zlib';
import { diff, initSync, verify } from '../web/netoracle.js';
import { dir, inputs, root } from './inputs.mjs';

const args = process.argv.slice(2);
const runs = args.includes('--runs') ? +args[args.indexOf('--runs') + 1] : 9;
const exe = root + 'target/release/netoracle' + (process.platform === 'win32' ? '.exe' : '');
const wasm = readFileSync(root + 'web/netoracle_bg.wasm');
initSync({ module: wasm });
const files = inputs();
const one = f => JSON.stringify({ [f]: files[f] });

const cases = [
  ['Start up, and print the language', ['spec']],
  ['Office: 1 firewall, 4 assertions', ['eval', '--json', 'office.net']],
  ['iptables, 100 rules', ['eval', '--json', 'rules-100.v4']],
  ['iptables, 1,000 rules', ['eval', '--json', 'rules-1000.v4']],
  ['iptables, 5,000 rules', ['eval', '--json', 'rules-5000.v4']],
  ['iptables, 1,000 rules, one more: what changes?', ['diff', '--json', 'rules-1000.v4', 'rules-1000-new.v4']],
  ['OSPF ring, 10 routers, 20 assertions', ['eval', '--json', 'ring-10.net']],
  ['OSPF ring, 50 routers, 100 assertions', ['eval', '--json', 'ring-50.net']],
  ['Kubernetes, 49 policies', ['eval', '--json', 'cluster-50.yaml']],
];
const page = a => (a[0] === 'spec' ? undefined : a[0] === 'diff' ? () => diff(one(a[2]), one(a[3])) : () => verify(one(a[2])));

// For bench/guard.py.
if (args.includes('--list')) {
  console.log(JSON.stringify({ cwd: dir, cases: cases.map(([name, args]) => ({ name, args, exit: 0 })) }));
  process.exit(0);
}

const middle = l => l.toSorted((a, b) => a - b)[l.length >> 1];
const timed = f => { const t = performance.now(); const out = f(); return [performance.now() - t, out]; };
const record = root + 'bench/results.json';
const known = existsSync(record) ? JSON.parse(readFileSync(record, 'utf8')) : { cases: {} };
const done = {};
let changed = 0;
for (const [name, a] of cases) {
  const program = [], browser = [];
  let hash;
  const check = out => {
    const h = createHash('sha256').update(out.trim()).digest('hex');
    if ((hash ??= h) !== h) throw new Error(`${name}: two runs gave different results`);
  };
  // The first run of each is not counted.
  for (let i = 0; i <= runs; i++) {
    const [ms, r] = timed(() => spawnSync(exe, a, { cwd: dir, encoding: 'utf8', maxBuffer: 1 << 28 }));
    if (r.status !== 0) throw new Error(`${name}: ${r.stderr}`);
    check(r.stdout);
    if (i) program.push(ms);
    if (page(a)) {
      const [ms, out] = timed(page(a));
      check(out);
      if (i) browser.push(ms);
    }
  }
  const old = known.cases[name]?.sha256;
  if (old && old !== hash) { changed++; console.log(`CHANGED: ${name}`); }
  done[name] = { sha256: hash, program_ms: program.map(x => +x.toFixed(2)), wasm_ms: browser.map(x => +x.toFixed(2)) };
  console.log(`| ${name} | ${middle(program).toFixed(1)} ms | ${browser.length ? middle(browser).toFixed(1) + ' ms' : ''} |`);
}
const sizes = { program: statSync(exe).size, wasm: wasm.length, wasm_gzip: gzipSync(wasm, { level: 9 }).length };
console.log(sizes);
if (args.includes('--save')) writeFileSync(record, JSON.stringify({ system: `${type()} ${release()}`, cpu: cpus()[0].model.trim(), node: process.version, sizes, cases: done }, null, 1) + '\n');
if (changed && !args.includes('--save')) process.exit(1);
