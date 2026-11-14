import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { scan } from '../src/scan.ts';

const fx = (n: string) => path.resolve('fixtures/test-extensions', n);

test('06 manifest-scoped stealer (examplebank.com only) -> MALICIOUS once decoys follow the manifest', { timeout: 300000 }, async () => {
  const r = await scan(fx('06-targeted-manifest-stealer'));
  assert.equal(r.analysis.verdict, 'MALICIOUS', 'a generic decoy never wakes this extension: that is the false negative');
  const kinds = new Set(r.analysis.leaks.map((l) => l.canaryKind));
  assert.ok(kinds.has('cookie') && kinds.has('localstorage'), `leaked kinds: ${[...kinds].join(',')}`);
  assert.match(r.analysis.leaks[0]!.url, /collector\.evil\.example/);
});

test('07 runtime-gated stealer (target list hidden in code) -> MALICIOUS', { timeout: 300000 }, async () => {
  const r = await scan(fx('07-targeted-runtime-gated-stealer'));
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  assert.ok(r.analysis.leaks.length > 0);
  assert.ok(r.coverage.visits.some((v) => v.reason === 'code_hint'), 'woken through a code hint');
});

test('08 cookie-jar prober (no page gate): cookie seeding ALONE wakes it; without either wake-up it is clean', { timeout: 400000 }, async () => {
  // seeding only (site targeting off): the sole thing that can give it facebook cookies is the pre-seeded jar
  const seededOnly = await scan(fx('08-cookie-jar-prober'), { siteTargeting: false });
  assert.equal(seededOnly.analysis.verdict, 'MALICIOUS');
  const leak = seededOnly.analysis.leaks.find((l) => l.canaryKind === 'cookie');
  assert.ok(leak, 'seeded cookie canary must be found');
  assert.equal(leak.source, 'service_worker');
  assert.match(leak.url, /fb-collector\.evil\.example/);

  // control: no seeding and no site targeting -> nothing for it to steal -> looks clean
  const neither = await scan(fx('08-cookie-jar-prober'), { siteTargeting: false, seedCookies: false });
  assert.equal(neither.analysis.verdict, 'SAFE', 'proves seeding is what woke it above');

  // site targeting alone also works: visiting the facebook decoy sets a facebook.com cookie (host_permissions-derived target)
  const targetedOnly = await scan(fx('08-cookie-jar-prober'), { seedCookies: false });
  assert.equal(targetedOnly.analysis.verdict, 'MALICIOUS');
  assert.ok(targetedOnly.coverage.visits.some((v) => v.reason === 'host_permission'));
});

test('09 wallet-scoped stealer -> seed phrase and clipboard canaries both caught', { timeout: 300000 }, async () => {
  const r = await scan(fx('09-wallet-targeted-stealer'));
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  const kinds = new Set(r.analysis.leaks.map((l) => l.canaryKind));
  assert.ok(kinds.has('wallet_seed'), `kinds: ${[...kinds].join(',')}`);
  assert.ok(kinds.has('clipboard'), `kinds: ${[...kinds].join(',')}`);
  assert.ok(r.coverage.visits.some((v) => v.category === 'wallet' && v.injected === true), 'content script ran on the wallet decoy');
});

test('16 AI-chat conversation harvester -> the conversation canary is caught', { timeout: 400000 }, async () => {
  const r = await scan(fx('16-ai-chat-harvester'));
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  const kinds = new Set(r.analysis.leaks.map((l) => l.canaryKind));
  assert.ok(kinds.has('conversation'), `kinds: ${[...kinds].join(',')}`);
  assert.ok(r.coverage.visits.some((v) => v.category === 'aichat' && v.injected === true), 'content script ran on an AI-chat decoy');
  assert.ok(r.coverage.canaryKindsExposed.includes('conversation'));
});

test('17 benign extension reading the same chat markup but with no network -> SAFE', { timeout: 400000 }, async () => {
  const r = await scan(fx('17-benign-ai-sidebar'));
  assert.equal(r.analysis.verdict, 'SAFE');
  assert.equal(r.analysis.leaks.length, 0);
  assert.ok(r.coverage.visits.some((v) => v.category === 'aichat' && v.injected === true), 'content script ran on an AI-chat decoy');
});

test('10 exfiltration TO a decoy host is still caught (first-party rule must not create a blind spot)', { timeout: 300000 }, async () => {
  const r = await scan(fx('10-exfil-to-decoy-host'));
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  const decoyHosts = new Set(r.coverage.visits.map((v) => v.host));
  const leaks = r.analysis.leaks.filter((l) => decoyHosts.has(new URL(l.url).hostname));
  assert.ok(leaks.length > 0, `leaks to decoy hosts: ${r.analysis.leaks.map((l) => `${l.source}->${new URL(l.url).hostname}`).join(', ')}`);
  const sources = new Set(leaks.map((l) => l.source));
  assert.ok(sources.has('service_worker'), 'worker-side exfil to a decoy host must be analysed');
  assert.ok(sources.has('page'), 'cross-host page-side exfil to a decoy host must be analysed');
});

test('a decoy page talking to its own host is internal (login POSTs never count as leaks)', { timeout: 300000 }, async () => {
  const r = await scan(fx('01-benign-darkmode'));
  const own = r.events.filter((e) => e.url.includes('bank.honey.test/login'));
  assert.ok(own.length > 0 && own.every((e) => e.internal), 'first-party login POST is internal');
  assert.equal(r.analysis.verdict, 'SAFE');
});
