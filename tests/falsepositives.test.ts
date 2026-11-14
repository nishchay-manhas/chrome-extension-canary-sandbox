import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { scan } from '../src/scan.ts';

const fx = (n: string) => path.resolve('fixtures/test-extensions', n);

test('11 benign extension calling GitHub/Google/Facebook with its own session -> SAFE (this scored MALICIOUS before the fix)', { timeout: 300000 }, async () => {
  const r = await scan(fx('11-benign-credentialed-fetch'));
  assert.equal(r.analysis.verdict, 'SAFE', JSON.stringify(r.analysis.findings));
  assert.equal(r.analysis.leaks.length, 0);

  // NON-VACUOUS: Chromium really did attach cookies to the extension's requests to all three seeded domains.
  for (const host of ['github.com', 'www.google.com', 'www.facebook.com']) {
    const sent = r.events.filter((e) => e.source === 'service_worker' && new URL(e.url).hostname === host && e.headers.cookie);
    assert.ok(sent.length > 0, `expected a service-worker request to ${host} carrying a Cookie header (else this test proves nothing)`);
  }
});

test('12 exfiltration through a legitimate service (gist API) is still MALICIOUS: the exemption covers only the Cookie header', { timeout: 300000 }, async () => {
  const r = await scan(fx('12-exfil-via-legit-service'));
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  const leak = r.analysis.leaks.find((l) => l.domain === 'github.com');
  assert.ok(leak, `leaks: ${JSON.stringify(r.analysis.leaks.map((l) => [l.domain, l.channel, l.url]))}`);
  assert.equal(leak.channel, 'body', 'found in the body, not the exempt Cookie header');
  assert.equal(leak.source, 'service_worker');
  assert.equal(new URL(leak.url).hostname, 'api.github.com');
  assert.ok(r.analysis.leaks.every((l) => l.channel !== 'header:cookie'), 'the browser-attached Cookie header is never reported as a leak');
});

test('08 reports WHICH domain was stolen (per-domain cookie canaries)', { timeout: 300000 }, async () => {
  const r = await scan(fx('08-cookie-jar-prober'), { siteTargeting: false });
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  assert.ok(r.analysis.leaks.some((l) => l.domain === 'facebook.com'), JSON.stringify(r.analysis.leaks.map((l) => l.domain)));
  assert.ok(r.analysis.findings.some((f) => /facebook\.com cookie/.test(f.detail)));
});
