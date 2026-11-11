import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import vm from 'node:vm';
import { instrumentExtension, SHIM_SOURCE } from '../src/runner/timewarp/instrument.ts';

const H = 3600 * 1000;

/** Fresh JS realm with the shim loaded. `serverTiming` fakes the navigation entry the sandbox's Server-Timing header produces. */
function realm(serverTiming?: Array<{ name: string; duration: number }>) {
  const perf = serverTiming
    ? { now: () => performance.now(), getEntriesByType: (t: string) => (t === 'navigation' ? [{ serverTiming }] : []) }
    : performance;
  const ctx: any = { console, setTimeout, clearTimeout, setInterval, clearInterval, Date, performance: perf };
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(SHIM_SOURCE, ctx);
  return ctx;
}
const run = (c: any, code: string) => vm.runInContext(code, c);

test('long setTimeout fires on warp, not before', async () => {
  const c = realm();
  run(c, `globalThis.hits = []; setTimeout(() => hits.push('a'), 24*3600*1000);`);
  await c.__tw.warp(23 * H);
  assert.deepEqual([...c.hits], []); // copy: arrays from a vm realm have a different prototype
  await c.__tw.warp(2 * H);
  assert.deepEqual([...c.hits], ['a']);
});

test('timers fire in due order and Date.now() reads the due time inside the callback', async () => {
  const c = realm();
  run(c, `
    globalThis.t0 = Date.now(); globalThis.seen = [];
    setTimeout(() => seen.push(['late', Date.now() - t0]), 10*3600*1000);
    setTimeout(() => seen.push(['early', Date.now() - t0]), 2*3600*1000);
  `);
  await c.__tw.warp(12 * H);
  assert.equal(c.seen[0][0], 'early');
  assert.equal(c.seen[1][0], 'late');
  assert.ok(Math.abs(c.seen[0][1] - 2 * H) < 2000, `early saw ${c.seen[0][1]}`);
  assert.ok(Math.abs(c.seen[1][1] - 10 * H) < 2000, `late saw ${c.seen[1][1]}`);
});

test('Date.now, new Date() and performance.now all advance by the warp', async () => {
  const c = realm();
  const before = run(c, 'Date.now()');
  const pBefore = run(c, 'performance.now()');
  await c.__tw.warp(48 * H);
  assert.ok(run(c, 'Date.now()') - before >= 48 * H);
  assert.ok(run(c, 'new Date().getTime()') - before >= 48 * H);
  assert.ok(run(c, 'performance.now()') - pBefore >= 48 * H);
  assert.equal(run(c, 'new Date(2020, 0, 15).getFullYear()'), 2020); // arguments still honoured
  assert.equal(run(c, 'new Date() instanceof Date'), true);
});

test('setInterval fires repeatedly across a warp', async () => {
  const c = realm();
  run(c, `globalThis.n = 0; setInterval(() => n++, 6*3600*1000);`);
  await c.__tw.warp(24 * H + 1000);
  assert.equal(c.n, 4);
});

test('clearTimeout / clearInterval cancel shimmed timers', async () => {
  const c = realm();
  run(c, `globalThis.n = 0; const t = setTimeout(() => n++, 5*3600*1000); clearTimeout(t);
          const i = setInterval(() => n++, 3600*1000); clearInterval(i);`);
  await c.__tw.warp(24 * H);
  assert.equal(c.n, 0);
});

test('short timers still run in real time', async () => {
  const c = realm();
  run(c, `globalThis.done = false; setTimeout(() => { done = true; }, 30);`);
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(c.done, true);
});

test('a self-re-arming 10ms polling chain cannot hang a warp (fire budget)', async () => {
  const c = realm();
  run(c, `globalThis.n = 0; globalThis.stop = false; (function tick() { n++; if (!stop) setTimeout(tick, 10); })();`);
  const t0 = Date.now();
  await c.__tw.warp(7 * 24 * H); // would be ~60 million iterations without the budget
  const took = Date.now() - t0;
  c.stop = true; // end the chain so the leftover real-time timer cannot keep this process alive
  assert.ok(took < 3000, `warp must return promptly, took ${took}ms`);
  assert.ok(c.n < 20000, `fired ${c.n} times`);
});

test('an exception in one callback does not stop the others', async () => {
  const c = realm();
  run(c, `globalThis.ok = false; setTimeout(() => { throw new Error('boom'); }, 1*3600*1000); setTimeout(() => { ok = true; }, 2*3600*1000);`);
  const orig = console.error;
  console.error = () => {};
  try { await c.__tw.warp(3 * H); } finally { console.error = orig; }
  assert.equal(c.ok, true);
});

test('a page served with Server-Timing "tw" starts with the warped clock, before any script runs', () => {
  const c = realm([{ name: 'tw', duration: 7 * 24 * H }]);
  const skew = run(c, 'Date.now()') - Date.now();
  assert.ok(Math.abs(skew - 7 * 24 * H) < 2000, `clock should start ~7d ahead, was ${skew}ms`);
  assert.equal(c.__tw.offset(), 7 * 24 * H);
  // the load-time check that previously saw real time: elapsed since a timestamp stored at day 0
  const storedAtDay0 = Date.now();
  assert.ok(run(c, 'Date.now()') - storedAtDay0 > 48 * H, 'a synchronous load-time gate (> 48h) now passes');
});

test('no Server-Timing, an unrelated entry, or garbage -> offset stays 0', () => {
  assert.equal(realm().__tw.offset(), 0);
  assert.equal(realm([{ name: 'db', duration: 50 }]).__tw.offset(), 0);
  assert.equal(realm([{ name: 'tw', duration: NaN }]).__tw.offset(), 0);
  assert.equal(realm([{ name: 'tw', duration: -5000 }]).__tw.offset(), 0, 'a negative value must not move the clock backwards');
});

test('keepClock: catch-up fires due timers (each seeing its due time) but leaves Date where it started', async () => {
  const c = realm([{ name: 'tw', duration: 7 * 24 * H }]);
  run(c, `globalThis.seen = []; const t0 = Date.now(); setTimeout(() => seen.push(Date.now() - t0), 24*3600*1000);`);
  const before = run(c, 'Date.now()');
  await c.__tw.warp(7 * 24 * H, true);
  assert.equal(c.seen.length, 1, 'the 24h timer fired');
  assert.ok(Math.abs(c.seen[0] - 24 * H) < 2000, `callback saw its due time, not the end of the window (${c.seen[0]})`);
  assert.ok(Math.abs(run(c, 'Date.now()') - before) < 2000, 'Date was NOT pushed a second +7d');
  assert.equal(c.__tw.offset(), 7 * 24 * H);
});

test('without keepClock a warp still advances Date (existing behaviour unchanged)', async () => {
  const c = realm();
  const before = run(c, 'Date.now()');
  await c.__tw.warp(5 * H);
  assert.ok(run(c, 'Date.now()') - before >= 5 * H);
});

test('instrumentExtension: classic worker + content scripts, original untouched', () => {
  const src = path.resolve('fixtures/test-extensions/04-mv3-worker-exfil');
  const before = fs.readFileSync(path.join(src, 'background.js'), 'utf8');
  const inst = instrumentExtension(src);
  try {
    const m = JSON.parse(fs.readFileSync(path.join(inst.dir, 'manifest.json'), 'utf8'));
    assert.deepEqual(m.content_scripts[0].js, ['__tw_shim_0.js', 'content.js']);
    assert.match(fs.readFileSync(path.join(inst.dir, 'background.js'), 'utf8'), /importScripts\('\/__tw_shim\.js', '\/__orig_background\.js'\)/);
    assert.equal(fs.readFileSync(path.join(inst.dir, '__orig_background.js'), 'utf8'), before);
    assert.equal(fs.readFileSync(path.join(src, 'background.js'), 'utf8'), before, 'source folder must not be modified');
  } finally {
    inst.cleanup();
  }
});

test('instrumentExtension: every content-script entry gets its OWN shim file (a shared file ran only once in Chrome)', () => {
  const tmp = fs.mkdtempSync(path.join(process.env.TEMP ?? '.', 'inst-multi-'));
  fs.writeFileSync(path.join(tmp, 'manifest.json'), JSON.stringify({
    manifest_version: 3, name: 'm', version: '1',
    content_scripts: [
      { matches: ['<all_urls>'], js: ['main.js'], world: 'MAIN', run_at: 'document_start' },
      { matches: ['<all_urls>'], js: ['iso.js'], run_at: 'document_start' },
      { matches: ['<all_urls>'], js: ['idle.js'] },
    ],
  }));
  for (const f of ['main.js', 'iso.js', 'idle.js']) fs.writeFileSync(path.join(tmp, f), '');
  const inst = instrumentExtension(tmp);
  try {
    const m = JSON.parse(fs.readFileSync(path.join(inst.dir, 'manifest.json'), 'utf8'));
    // MAIN world entries must NOT be shimmed: the shim uses chrome.runtime APIs unavailable in MAIN world
    // and prepending it causes Chrome to silently drop the entire entry.
    const [mainEntry, isoEntry, idleEntry] = m.content_scripts;
    assert.deepEqual(mainEntry.js, ['main.js'], 'MAIN world entry must not have a shim prepended');
    // Isolated entries each get their own distinct shim
    const isoShim = isoEntry.js[0];
    const idleShim = idleEntry.js[0];
    assert.notEqual(isoShim, idleShim, `shim file names must be distinct, got ${isoShim} and ${idleShim}`);
    for (const s of [isoShim, idleShim]) {
      assert.ok(fs.existsSync(path.join(inst.dir, s)), `${s} must exist`);
      assert.equal(fs.readFileSync(path.join(inst.dir, s), 'utf8'), SHIM_SOURCE);
    }
    assert.deepEqual(isoEntry.js.slice(1), ['iso.js'], 'iso entry original script must follow the shim');
    assert.deepEqual(idleEntry.js.slice(1), ['idle.js'], 'idle entry original script must follow the shim');
  } finally {
    inst.cleanup();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('instrumentExtension: module worker in a subfolder', () => {
  const tmp = fs.mkdtempSync(path.join(process.env.TEMP ?? '.', 'inst-mod-'));
  fs.mkdirSync(path.join(tmp, 'bg'));
  fs.writeFileSync(path.join(tmp, 'manifest.json'), JSON.stringify({ manifest_version: 3, name: 'm', version: '1', background: { service_worker: 'bg/sw.js', type: 'module' } }));
  fs.writeFileSync(path.join(tmp, 'bg', 'sw.js'), 'export const x = 1;');
  const inst = instrumentExtension(tmp);
  try {
    assert.equal(fs.readFileSync(path.join(inst.dir, 'bg', 'sw.js'), 'utf8'), "import '/__tw_shim.js';\nimport '/bg/__orig_sw.js';\n");
    assert.ok(fs.existsSync(path.join(inst.dir, 'bg', '__orig_sw.js')));
  } finally {
    inst.cleanup();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
