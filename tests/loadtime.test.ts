import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { scan } from '../src/scan.ts';

const fx = (n: string) => path.resolve('fixtures/test-extensions', n);
const firstWarpAt = (r: Awaited<ReturnType<typeof scan>>) => r.coverage.actions.find((a) => a.kind === 'warp')?.t ?? Infinity;

test('13 load-time date gate: a new page load after the warp must already see the warped clock', { timeout: 300000 }, async () => {
  const r = await scan(fx('13-load-time-date-gate'));
  assert.equal(r.analysis.verdict, 'MALICIOUS', 'the gate is evaluated at load; the clock must be warped BEFORE the page runs');
  const leak = r.analysis.leaks.find((l) => l.canaryKind === 'cookie');
  assert.ok(leak, 'cookie canary must be found');
  assert.ok(leak.t > firstWarpAt(r), 'must fire on a later visit, not during the day-0 session');
});

test('15 sleeper in an isolated-world entry listed AFTER a main-world entry is still warped (shim ran only once before)', { timeout: 300000 }, async () => {
  const r = await scan(fx('15-two-entry-content-sleeper'));
  assert.equal(r.analysis.verdict, 'MALICIOUS', 'the isolated-world sleeper must be warped even though a MAIN entry comes first');
  assert.ok(r.analysis.leaks.some((l) => l.canaryKind === 'cookie'));
  assert.ok(r.coverage.visits.every((v) => v.injected === true), 'the coverage marker must be set on every page: ' + JSON.stringify(r.coverage.visits.map((v) => v.injected)));
  const control = await scan(fx('15-two-entry-content-sleeper'), { timeWarp: false });
  assert.equal(control.analysis.verdict, 'SAFE', 'without Time-Warp it is dormant');
});

test('13 control: with Time-Warp off the same extension stays quiet (proves the warp is what triggers it)', { timeout: 300000 }, async () => {
  const r = await scan(fx('13-load-time-date-gate'), { timeWarp: false });
  assert.equal(r.analysis.verdict, 'SAFE');
});
