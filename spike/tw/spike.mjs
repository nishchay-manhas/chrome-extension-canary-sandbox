import { chromium } from 'playwright';
import http from 'node:http';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';

const SHIM = path.resolve('src/runner/timewarp/shim.js');
const srcExt = path.resolve('spike/tw/ext');

/** Copy the extension and load the time-warp shim before its own code (SW wrapper + content-script prefix). */
function instrument(src) {
  const dst = fs.mkdtempSync(path.join(os.tmpdir(), 'tw-inst-'));
  fs.cpSync(src, dst, { recursive: true });
  fs.copyFileSync(SHIM, path.join(dst, '__tw_shim.js'));
  const mf = path.join(dst, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mf, 'utf8'));
  for (const cs of m.content_scripts ?? []) cs.js = ['__tw_shim.js', ...(cs.js ?? [])];
  const sw = m.background?.service_worker;
  if (sw) {
    const origRel = path.posix.join(path.posix.dirname(sw), '__orig_' + path.posix.basename(sw));
    fs.renameSync(path.join(dst, sw), path.join(dst, origRel));
    const wrapper = m.background.type === 'module'
      ? `import '/__tw_shim.js';\nimport '/${origRel}';\n`
      : `importScripts('/__tw_shim.js', '/${origRel}');\n`;
    fs.writeFileSync(path.join(dst, sw), wrapper);
  }
  fs.writeFileSync(mf, JSON.stringify(m, null, 2));
  return dst;
}
let extPath = srcExt;
const srv = http.createServer((_q, res) => { res.setHeader('content-type', 'text/html'); res.end('<html><body>hi</body></html>'); });
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const url = `http://127.0.0.1:${srv.address().port}/`;
const SLEEPERS = ['main-now', 'cs-timeout', 'cs-interval', 'main-timeout', 'sw-alarm', 'sw-dategate', 'sw-timeout'];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function phase(name, body, opts = {}) {
  if (process.env.ONLY && !process.env.ONLY.split(',').some((p) => name.startsWith(p))) return;
  extPath = opts.instrument ? instrument(srcExt) : srcExt;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'tw-'));
  const fired = new Set();
  const ctx = await chromium.launchPersistentContext(profile, {
    executablePath: process.env.EXT_SANDBOX_CHROME, headless: true, chromiumSandbox: true,
    args: [`--disable-extensions-except=${extPath}`, `--load-extension=${extPath}`, '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1'],
  });
  await ctx.route('**/*', (route) => {
    const u = route.request().url();
    if (u.startsWith('http://127.0.0.1')) return route.fallback();
    const m = /c\.example\/([\w-]+)/.exec(u);
    if (m) fired.add(m[1]);
    return route.fulfill({ status: 200, body: '{}' }).catch(() => {});
  });
  if (opts.instrument) await ctx.addInitScript({ path: SHIM }); // main world of every page
  let sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent('serviceworker', { timeout: 8000 }).catch(() => null));
  let note = '';
  try { note = (await body(ctx, () => sw, (n) => (sw = n))) ?? ''; } catch (e) { note = 'ERROR ' + String(e.message).split('\n')[0]; }
  await sleep(500);
  console.log(`\n== ${name} ==`);
  for (const s of SLEEPERS) console.log(`  ${fired.has(s) ? 'FIRED ' : '  -   '} ${s}`);
  if (note) console.log('  note:', note);
  await ctx.close();
  fs.rmSync(profile, { recursive: true, force: true });
}

// P0: baseline, no warp. No sleeper should fire.
await phase('P0 baseline (no warp, 4s)', async (ctx) => { const p = await ctx.newPage(); await p.goto(url); await sleep(4000); });

// P1: Playwright clock API on the page (patches the MAIN world; does it reach the isolated world?)
await phase('P1 page.clock.install + runFor(24h)', async (ctx) => {
  const p = await ctx.newPage();
  await p.clock.install();
  await p.goto(url);
  await sleep(1500);
  await p.clock.runFor('24:00:05');
  await sleep(1000);
});

// P2: CDP virtual time on the page (renderer scheduler: should cover ALL worlds in the page)
await phase('P2 CDP Emulation.setVirtualTimePolicy (48h budget)', async (ctx) => {
  const p = await ctx.newPage();
  const cdp = await ctx.newCDPSession(p);
  await cdp.send('Emulation.setVirtualTimePolicy', { policy: 'pauseIfNetworkFetchesPending', budget: 48 * 3600 * 1000 });
  await p.goto(url);
  await sleep(4000);
});

// P3: service worker alarms: re-schedule every alarm to fire in 300ms, from inside the worker
await phase('P3 sw.evaluate: pull alarms forward', async (ctx, getSw) => {
  const p = await ctx.newPage(); await p.goto(url); await sleep(1500);
  const sw = getSw();
  const before = await sw.evaluate(async () => (await chrome.alarms.getAll()).map((a) => a.name));
  await sw.evaluate(async () => { for (const a of await chrome.alarms.getAll()) chrome.alarms.create(a.name, { when: Date.now() + 300 }); });
  await sleep(1500);
  return 'alarms before: ' + JSON.stringify(before);
});

// P4: service worker Date shift (+3 days) then re-deliver the event that makes the worker check elapsed time
await phase('P4 sw.evaluate: shift Date +3d, reload page to re-send event', async (ctx, getSw) => {
  const p = await ctx.newPage(); await p.goto(url); await sleep(1500);
  const sw = getSw();
  await sw.evaluate(() => {
    const off = 3 * 24 * 3600 * 1000, RD = Date, rn = RD.now.bind(RD);
    globalThis.Date = new Proxy(RD, { construct: (t, a) => (a.length ? new t(...a) : new t(rn() + off)), get: (t, k) => (k === 'now' ? () => rn() + off : t[k]) });
  });
  await p.reload(); await sleep(1500);
});

// P5: does the worker restart (and lose patches) when idle? measure how long it survives
await phase('P5 worker lifetime (idle 40s)', async (ctx, getSw) => {
  const p = await ctx.newPage(); await p.goto(url); await sleep(1000);
  const sw = getSw();
  await sw.evaluate(() => { globalThis.__marker = 1; });
  await p.close();
  await sleep(40000);
  const alive = await sw.evaluate(() => globalThis.__marker).catch((e) => 'evaluate failed: ' + String(e.message).split('\n')[0]);
  return 'marker after 40s idle: ' + alive + ' (undefined/failed => worker was restarted)';
});

async function warpAll(ctx, sw, ms) {
  const swRes = await sw.evaluate((m) => globalThis.__tw.warp(m), ms).catch((e) => 'sw warp failed: ' + String(e.message).split('\n')[0]);
  for (const p of ctx.pages()) {
    await p.evaluate((m) => { document.documentElement.setAttribute('data-tw-warp', String(m)); document.dispatchEvent(new Event('__tw_warp')); }, ms).catch(() => {});
  }
  return swRes;
}
const H = 3600 * 1000;

// P6a: instrumented extension, NO warp: instrumentation alone must not make any sleeper fire
await phase('P6a instrumented baseline (no warp, 4s)', async (ctx) => { const p = await ctx.newPage(); await p.goto(url); await sleep(4000); }, { instrument: true });

// P6b: instrumented extension, cumulative warp stages 1h, 24h, 48h, 7d
await phase('P6b instrumented + staged warp (1h,24h,48h,7d)', async (ctx, getSw) => {
  const p = await ctx.newPage(); await p.goto(url); await sleep(1500);
  const sw = getSw();
  const pre = await sw.evaluate(() => ({ off: __tw.offset(), pending: __tw.pending().length }));
  let log = 'sw shim before: ' + JSON.stringify(pre);
  for (const [stage, ms] of [['1h', H], ['24h', 23 * H], ['48h', 24 * H], ['7d', 5 * 24 * H]]) {
    const r = await warpAll(ctx, sw, ms);
    log += ` | ${stage}->${JSON.stringify(r)}`;
    await sleep(700);
  }
  await p.reload(); await sleep(1500); // re-deliver the page-loaded event so the date gate is re-evaluated
  return log;
}, { instrument: true });

// P7: why does the injected main-world script not fire its beacon?
await phase('P7 main-world injection diagnosis', async (ctx) => {
  const p = await ctx.newPage();
  const msgs = [];
  p.on('console', (m) => msgs.push('console:' + m.text().slice(0, 150)));
  p.on('pageerror', (e) => msgs.push('pageerror:' + String(e.message).slice(0, 150)));
  p.on('requestfailed', (r) => msgs.push('reqfailed:' + r.url().slice(0, 60) + ' ' + (r.failure()?.errorText ?? '')));
  p.on('request', (r) => { if (r.url().includes('c.example')) msgs.push('req:' + r.url().slice(0, 60)); });
  await p.goto(url); await sleep(2500);
  const info = await p.evaluate(() => ({ ran: window.__mainRan ?? null, scripts: document.scripts.length, csp: document.querySelector('meta[http-equiv]')?.outerHTML ?? null }));
  return JSON.stringify(info) + ' | ' + msgs.join(' ; ');
});

srv.close();
