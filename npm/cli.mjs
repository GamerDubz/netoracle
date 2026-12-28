#!/usr/bin/env node
// `npx` version: the same checks as the native program, always with JSON results.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { parseArgs } from 'node:util';
import { diff, render, spec, trace, verify, version } from './index.mjs';

const HELP = `netoracle ${version()} (Node)

  netoracle eval FILE...             check assertions and look for mistakes; prints JSON
  netoracle diff OLD NEW             which packets a change newly allows or blocks; prints JSON
  netoracle trace FILE... --packet "tcp 10.0.1.5 10.0.2.9 443"   or @FILE with one packet in each line
  netoracle render FILE... -o F.svg  draw it; OLD NEW --diff draws the change
  netoracle spec                     the net-pipe language and the JSON output

In diff, several files for one side are joined with commas. --strict exits with code 3 when something is wrong.
The native program also has PNG pictures, an MCP server and the web page.`;

function load(paths) {
  const files = {};
  for (const p of paths) {
    files[p] = readFileSync(p === '-' ? 0 : p, 'utf8');
    // `| iptables rules.v4` pulls in a file that lies next to this one.
    for (const [, f] of files[p].matchAll(/\|\s*(?:iptables|nft)\s+(\S+)\s*$/gm)) {
      const near = join(dirname(p), f);
      if (!(f in files) && (existsSync(near) || existsSync(f))) files[f] = readFileSync(existsSync(near) ? near : f, 'utf8');
    }
  }
  return files;
}

function main() {
  const { values: o, positionals: [cmd, ...rest] } = parseArgs({
    allowPositionals: true,
    options: { strict: { type: 'boolean' }, json: { type: 'boolean' }, diff: { type: 'boolean' }, packet: { type: 'string' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'V' }, out: { type: 'string', short: 'o' } },
  });
  if (o.version) return console.log(`netoracle ${version()}`);
  if (o.help || !cmd) { console.log(HELP); process.exitCode = o.help ? 0 : 2; return; }
  const emit = s => (o.out ? writeFileSync(o.out, s) : process.stdout.write(s));
  const two = () => {
    if (rest.length !== 2) throw new Error('give two files: the old configuration and the new one');
    return rest.map(s => load(s.split(',')));
  };
  if (cmd !== 'spec' && !rest.length) throw new Error('which file?');
  let ok = true;
  if (cmd === 'spec') emit(spec());
  else if (cmd === 'eval') { const r = verify(load(rest)); ok = r.ok; emit(JSON.stringify(r) + '\n'); }
  else if (cmd === 'diff') { const r = diff(...two()); ok = r.ok; emit(JSON.stringify(r) + '\n'); }
  else if (cmd === 'trace') {
    if (!o.packet) throw new Error('which packet? --packet "tcp 10.0.1.5 10.0.2.9 443"');
    const many = o.packet.startsWith('@');
    const l = trace(load(rest), many ? readFileSync(o.packet.slice(1), 'utf8') : o.packet);
    ok = l.every(t => t.ends.every(e => e.delivered));
    emit(JSON.stringify(many ? l : l[0]) + '\n');
  }
  else if (cmd === 'render') {
    if (o.out && !/\.svg$/i.test(o.out)) throw new Error('this version writes .svg only');
    const [old, now] = o.diff ? two() : [undefined, load(rest)];
    emit(render(now, old));
    ok = !o.strict || (old ? diff(old, now) : verify(now)).ok;
  } else throw new Error(`unknown command ${cmd}; see netoracle --help`);
  if (o.strict && !ok) process.exitCode = 3;
}
try {
  main();
} catch (e) {
  console.error(e.message ?? String(e));
  process.exitCode = 2;
}
