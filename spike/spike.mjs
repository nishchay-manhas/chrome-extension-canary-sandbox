import { chromium } from 'playwright';
import http from 'node:http';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';

const extPath = path.resolve('spike/ext');
const srv = http.createServer((req, res) => {
  res.setHeader('content-type', 'text/html');
  res.end('<html><body><script>localStorage.setItem("tok","CANARY_TOKEN_123")</script>hi</body></html>');
});
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const port = srv.address().port;

const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'spike-'));
const headless = process.env.HEADED ? false : true;
const ctx = await chromium.launchPersistentContext(profile, {
  ...(process.env.CHROME_EXE ? { executablePath: process.env.CHROME_EXE } : { channel: 'chromium' }),
  headless,
  args: [`--disable-extensions-except=${extPath}`, `--load-extension=${extPath}`],
});

const seen = { playwrightRequest: [], route: [], cdp: [] };
ctx.on('request', (r) => seen.playwrightRequest.push(r.url()));
await ctx.route('**/*', async (route) => {
  const rq = route.request();
  if (rq.url().startsWith('http://127.0.0.1')) return route.fallback();
  seen.route.push(rq.method() + ' ' + rq.url() + (rq.serviceWorker() ? ' [SW]' : '') + ' body=' + rq.postData());
  await route.fulfill({ status: 200, body: 'ok' }).catch(() => {});
});

// CDP browser-level auto-attach
const browser = ctx.browser();
let cdpBrowser;
try {
  cdpBrowser = await browser.newBrowserCDPSession();
  cdpBrowser.on('Target.attachedToTarget', async ({ sessionId, targetInfo }) => {
    seen.cdp.push('attached:' + targetInfo.type + ':' + targetInfo.url.slice(0, 60));
  });
  await cdpBrowser.send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
} catch (e) { seen.cdp.push('cdp-error:' + e.message); }

let sw = ctx.serviceWorkers()[0];
if (!sw) sw = await ctx.waitForEvent('serviceworker', { timeout: 10000 }).catch(() => null);
console.log('service worker found:', !!sw, sw?.url());

const page = await ctx.newPage();
await page.goto(`http://127.0.0.1:${port}/`);
await new Promise((r) => setTimeout(r, 3000));

console.log('headless:', headless);
console.log('browser version:', browser.version());
console.log(JSON.stringify(seen, null, 2));
await ctx.close();
srv.close();
