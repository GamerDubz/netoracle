// The checker for Node. Every input is one text, or an object of file names and texts.
import { readFileSync } from 'node:fs';
import * as wasm from './lib/netoracle.js';

wasm.initSync({ module: readFileSync(new URL('./lib/netoracle_bg.wasm', import.meta.url)) });
const text = x => (typeof x === 'string' ? x : JSON.stringify(x));
export const spec = wasm.spec;
export const version = wasm.version;
/** What `netoracle eval --json` prints, as an object. Throws when the input cannot be read. */
export const verify = files => JSON.parse(wasm.verify(text(files)));
/** What `netoracle diff --json` prints, as an object. */
export const diff = (old, now) => JSON.parse(wasm.diff(text(old), text(now)));
/** An SVG picture of the network; with `old`, of what changed since then. */
export const render = (files, old) => wasm.render(text(files), old === undefined ? undefined : text(old), true);
