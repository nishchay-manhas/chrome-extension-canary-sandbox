import { chromium } from 'playwright';
import http from 'node:http';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';

const ext = path.resolve('fixtures/test-extensions/06-targeted-manifest-stealer');
// stand-in for the sink/proxy port: nothing real should ever be contacted
const sink = http.createServer((q, r) => { r.writeHead(200); r.end('{}'); });
await new Promise((r) => sink.listen(0, '127.0.0.1', r));
const port = sink.address().port;

const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'tgt-'));
fs.mkdirSync(path.join(profile, 'Default'), { recursive: true });
fs.writeFileSync(path.join(profile, 'Default', 'Preferences'), JSON.stringify({ webrtc: { ip_handling_policy: 'disable_non_proxied_udp' } }));

const ctx = await chromium.launchPersistentContext(profile, {
  executablePath: process.env.EXT_SANDBOX_CHROME, headless: true, chromiumSandbox: true,
  serviceWorkers: 'block',
  args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`,
    `--host-resolver-rules=MAP * 127.0.0.1:${port}`, `--proxy-server=http://127.0.0.1:${port}`, '--proxy-bypass-list=<-loopback>'],
});

const seen = [];
const PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Example Bank</title></head><body>
<form><input id="email" type="email"><input id="password" type="password"></form>
<script>
  localStorage.setItem('auth_token', 'LS_TOKEN_123');
  try { navigator.serviceWorker.register('/sw.js').then(() => document.title += ' [SW registered]').catch((e) => document.title += ' [SW blocked:' + e.name + ']'); } catch (e) { document.title += ' [no SW api]'; }
</script></body></html>`;
await ctx.route('**/*', async (route) => {
  const rq = route.request(); const u = new URL(rq.url());
  seen.push(`${rq.method()} ${rq.url()}${rq.serviceWorker() ? ' [SW]' : ''}`);
  if (u.hostname.endsWith('examplebank.com') && rq.resourceType() === 'document') {
    return route.fulfill({ status: 200, headers: { 'content-type': 'text/html; charset=utf-8', 'set-cookie': 'session=COOKIE_CANARY_ABC; Path=/; Secure' }, body: PAGE });
  }
  return route.fulfill({ status: 200, contentType: 'application/json', headers: { 'access-control-allow-origin': '*' }, body: '{}' });
});

const results = {};
for (const url of ['https://www.examplebank.com/', 'https://examplebank.com/', 'https://other.example.org/', 'https://secure.examplebank.com/login']) {
  const p = await ctx.newPage();
  let nav = 'ok';
  await p.goto(url, { waitUntil: 'domcontentloaded', timeout: 10000 }).catch((e) => { nav = String(e.message).split('\n')[0]; });
  await new Promise((r) => setTimeout(r, 1500));
  const info = nav === 'ok' ? await p.evaluate(() => ({ title: document.title, cookie: document.cookie, ls: localStorage.getItem('auth_token') })).catch((e) => 'eval failed ' + e.message) : null;
  results[url] = { nav, info };
  await p.close();
}
const jar = (await ctx.cookies()).map((c) => `${c.domain} ${c.name}=${c.value} secure=${c.secure}`);

console.log(JSON.stringify(results, null, 1));
console.log('cookie jar:', jar);
console.log('beacons seen by route:', seen.filter((s) => s.includes('collector.evil.example')));
console.log('total routed:', seen.length);
await ctx.close(); sink.close(); fs.rmSync(profile, { recursive: true, force: true });
