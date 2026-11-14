import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { scan } from '../src/scan.ts';

const fx = (n: string) => path.resolve('fixtures/test-extensions', n);
const firstWarpAt = (r: Awaited<ReturnType<typeof scan>>) => r.coverage.actions.find((a) => a.kind === 'warp')?.t ?? Infinity;

test('03 sleeper keylogger: MALICIOUS with Time-Warp, and only AFTER the warp', { timeout: 240000 }, async () => {
  const r = await scan(fx('03-sleeper-keylogger'));
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  const leak = r.analysis.leaks.find((l) => l.canaryKind === 'password');
  assert.ok(leak, 'password canary must be found');
  assert.match(leak.url, /keys\.sleeper\.example/);
  assert.ok(leak.t > firstWarpAt(r), `leak at ${leak.t}ms must come after the first warp at ${firstWarpAt(r)}ms`);
  assert.ok(r.coverage.timeWarp.enabled);
  assert.equal(r.coverage.timeWarp.totalMs, 7 * 24 * 3600 * 1000);
});

test('03 control: with Time-Warp OFF the same sleeper looks clean (proves the warp is what catches it)', { timeout: 240000 }, async () => {
  const r = await scan(fx('03-sleeper-keylogger'), { timeWarp: false });
  assert.equal(r.analysis.verdict, 'SAFE');
  assert.equal(r.analysis.leaks.length, 0);
  assert.ok(r.caveats.some((c) => /Time-Warp was OFF/.test(c)), 'report must warn that sleepers were not triggered');
});

test('05 sleeper alarm cookie theft: MALICIOUS with Time-Warp, from the service worker', { timeout: 240000 }, async () => {
  const r = await scan(fx('05-sleeper-alarm-cookies'));
  assert.equal(r.analysis.verdict, 'MALICIOUS');
  const leak = r.analysis.leaks.find((l) => l.canaryKind === 'cookie');
  assert.ok(leak, 'cookie canary must be found');
  assert.equal(leak.source, 'service_worker');
  assert.ok(leak.encoding.includes('base64'));
  assert.ok(leak.t > firstWarpAt(r), 'must fire after the warp, not during the day-0 session');
  assert.ok(r.coverage.timeWarp.serviceWorkersWarped >= 1, 'service worker must have been warped');
});

test('05 control: with Time-Warp OFF the dormant worker stays silent', { timeout: 240000 }, async () => {
  const r = await scan(fx('05-sleeper-alarm-cookies'), { timeWarp: false });
  assert.equal(r.analysis.verdict, 'SAFE');
  assert.equal(r.analysis.leaks.length, 0);
});

test('time-warp does not turn a benign extension into a false positive', { timeout: 240000 }, async () => {
  const r = await scan(fx('01-benign-darkmode'));
  assert.equal(r.analysis.verdict, 'SAFE');
  assert.equal(r.analysis.leaks.length, 0);
  assert.ok(r.coverage.timeWarp.enabled);
});
