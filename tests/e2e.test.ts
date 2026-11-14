import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { scan } from '../src/scan.ts';

const fx = (n: string) => path.resolve('fixtures/test-extensions', n);

test('01 benign dark mode -> SAFE, no leaks, ping observed', { timeout: 240000 }, async () => {
  const r = await scan(fx('01-benign-darkmode'));
  assert.equal(r.analysis.verdict, 'SAFE');
  assert.equal(r.analysis.leaks.length, 0);
  assert.ok(r.analysis.externalHosts.includes('telemetry.darkmode.example'), 'benign ping should be captured');
  assert.ok(r.coverage.serviceWorkerObserved);
});

test('02 instant cookie stealer -> MALICIOUS, base64 cookie canary', { timeout: 240000 }, async () => {
  const r = await scan(fx('02-instant-cookie-stealer'));
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  const leak = r.analysis.leaks.find((l) => l.canaryKind === 'cookie');
  assert.ok(leak, 'cookie canary must be found');
  assert.ok(leak.encoding.includes('base64'));
  assert.match(leak.url, /collector\.evil\.example/);
});

test('04 MV3 worker exfil -> MALICIOUS, attributed to the service worker', { timeout: 240000 }, async () => {
  const r = await scan(fx('04-mv3-worker-exfil'));
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  const leak = r.analysis.leaks.find((l) => l.canaryKind === 'localstorage');
  assert.ok(leak, 'localStorage canary must be found');
  assert.equal(leak.source, 'service_worker');
  assert.equal(leak.channel, 'body');
});
