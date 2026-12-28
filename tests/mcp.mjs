// Talks to `netoracle mcp` with the official clients, in the current protocol and in the one before it.
// First: bash build.sh && npm ci --prefix tests
import assert from 'node:assert/strict';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Client as OldClient } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport as OldStdio } from '@modelcontextprotocol/sdk/client/stdio.js';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const root = fileURLToPath(new URL('..', import.meta.url));
const command = root + 'target/release/netoracle' + (process.platform === 'win32' ? '.exe' : '');
const how = { command, args: ['mcp'], cwd: root };
const me = { name: 'test', version: '1' };

const now = new Client(me, { versionNegotiation: { mode: 'auto' } });
await now.connect(new StdioClientTransport(how));
assert.equal(now.getProtocolEra(), 'modern');
const before = new OldClient(me);
await before.connect(new OldStdio(how));

for (const c of [now, before]) {
  const { tools } = await c.listTools();
  assert.deepEqual(tools.map(t => t.name), ['spec', 'verify', 'diff', 'render']);
  // About four characters to a token: this keeps the tools well under 1,000 tokens.
  assert.ok(JSON.stringify(tools).length < 3100, 'the tool list has grown');
  const call = async (name, args = {}) => {
    const r = await c.callTool({ name, arguments: args });
    return { bad: r.isError === true, ...r.content[0] };
  };
  assert.match((await call('spec')).text, /^net-pipe:/);

  // By path, by text, and by text that names a file.
  const good = JSON.parse((await call('verify', { config: 'examples/office.net' })).text);
  assert.deepEqual([good.ok, good.passed, good.failed], [true, 4, 0]);
  const text = readFileSync(root + 'examples/office.net', 'utf8');
  assert.equal(JSON.parse((await call('verify', { config: text })).text).passed, 4);

  // A text is sent once: later calls name it, and say only what is different.
  assert.match(good.id, /^@\d+$/);
  const verify = async args => JSON.parse((await call('verify', args)).text);
  assert.equal((await verify({ config: text })).id, (await verify({ config: text })).id);
  const { traces } = await verify({ config: good.id, packets: 'tcp 10.0.1.50 10.0.2.20 5432\ntcp 10.0.1.51 10.0.2.20 5432' });
  assert.deepEqual(traces.map(t => t.ends[0].delivered), [true, false]);
  assert.match(traces[1].ends[0].result, /forward/);
  const rule = '   | forward allow tcp/5432 laptop -> db';
  const bad = await verify({ config: good.id, change: `-${rule}\n+   | forward allow tcp/5432 any -> db\n+   | dnat tcp/5432 any -> 203.0.113.2 to db` });
  assert.deepEqual([bad.base, bad.ok, bad.failed, bad.broken.length], [good.id, false, 1, 1]);
  assert.ok(bad.newly_allowed.some(x => x.outside && x.to === 'db'));
  assert.deepEqual(bad.asserts.map(a => a.pass), [false]);
  // Several changes to one base, and one that cannot be made does not stop the others.
  const { tries } = await verify({ config: good.id, change: `-${rule}\n===\n+host printer 10.0.1.60/24 gw 10.0.1.1\n===\n-nothing like this` });
  assert.deepEqual(tries.map(t => t.ok), [false, true, undefined]);
  assert.match(tries[2].error, /not in/);
  assert.equal((await verify({ config: tries[1].id })).passed, 4);
  const back = JSON.parse((await call('diff', { old: bad.id, new: good.id })).text);
  assert.deepEqual([back.ok, back.fixed.length], [true, 1]);
  assert.ok((await call('verify', { config: '@999' })).bad);

  const open = text.replace('forward allow tcp/5432 laptop -> db', 'forward allow tcp/5432 any -> db');
  const d = JSON.parse((await call('diff', { old: text, new: open + '\nfw | dnat tcp/5432 any -> 203.0.113.2 to db' })).text);
  assert.equal(d.ok, false);
  assert.ok(d.newly_allowed.some(x => x.outside && x.to === 'db'));

  const png = await call('render', { config: text });
  assert.equal(png.mimeType, 'image/png');
  assert.equal(Buffer.from(png.data, 'base64').subarray(1, 4).toString(), 'PNG');
  assert.match((await call('render', { config: text, out: 'target/mcp.svg' })).text, /^wrote/);
  assert.ok(existsSync(root + 'target/mcp.svg'));
  rmSync(root + 'target/mcp.svg');

  // Mistakes come back as text that says what to correct.
  for (const [args, says] of [[{ config: 'gone.net' }, /no file/], [{}, /config/], [{ config: 'host a 10.0.0.1/24\nhots b 10.0.0.2/24' }, /line 2/]]) {
    const r = await call('verify', args);
    assert.ok(r.bad);
    assert.match(r.text, says);
  }
  assert.ok((await call('render', { config: text, out: 'README.md' })).bad);
  await assert.rejects(call('nothing'));
  await c.close();
}
console.log('MCP: both protocols work');
