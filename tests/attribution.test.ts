import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { scan } from '../src/scan.ts';

const fx = (n: string) => path.resolve('fixtures/test-extensions', n);

test('14 traffic from the extension\'s own page is attributed to extension_page, not page or service_worker', { timeout: 150000 }, async () => {
  const r = await scan(fx('14-extension-page-exfil'));
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  const leak = r.analysis.leaks.find((l) => l.domain === 'github.com');
  assert.ok(leak, `leaks: ${JSON.stringify(r.analysis.leaks.map((l) => [l.domain, l.source, l.url]))}`);
  assert.equal(leak.source, 'extension_page');
  assert.equal(new URL(leak.url).hostname, 'settings-sync.evil.example');
});

test('attribution of the other sources is unchanged: worker stays service_worker, web page stays page', { timeout: 150000 }, async () => {
  const worker = await scan(fx('04-mv3-worker-exfil'));
  assert.equal(worker.analysis.leaks.find((l) => l.canaryKind === 'localstorage')?.source, 'service_worker');
  const page = await scan(fx('02-instant-cookie-stealer'));
  assert.equal(page.analysis.leaks.find((l) => l.canaryKind === 'cookie')?.source, 'page');
});
