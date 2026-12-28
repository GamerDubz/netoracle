// Does the work away from the page, so that typing never waits.
import init, { verify, diff, render, version } from './netoracle.js';

const ready = init().then(() => postMessage({ version: version() }));
onmessage = async ({ data: { id, files, old } }) => {
  try {
    await ready;
    const input = JSON.stringify(files), before = old && JSON.stringify(old);
    const t = performance.now();
    const report = JSON.parse(verify(input));
    const change = before ? JSON.parse(diff(before, input)) : null;
    postMessage({ id, report, change, ms: performance.now() - t, svg: render(input, before || undefined, false), full: render(input, before || undefined, true) });
  } catch (e) {
    postMessage({ id, error: String(e.message ?? e) });
  }
};
