/** The opaque-payload heuristic must flag real encrypted-looking blobs but not telemetry, identifiers or parameters. */
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { analyze } from '../src/analyzer/score.ts';
import { generateCanaries } from '../src/honey/canary.ts';
import type { NetEvent } from '../src/telemetry/types.ts';

const canaries = generateCanaries();
let id = 1;
const get = (url: string): NetEvent => ({ id: id++, t: id, via: 'route', source: 'service_worker', method: 'GET', url, headers: {}, internal: false });
const verdictOf = (url: string) => analyze([get(url)], canaries).verdict;

test('random bytes (base64url) in a query string are SUSPICIOUS', () => {
  assert.equal(verdictOf('https://collector.test/p?d=' + randomBytes(48).toString('base64url')), 'SUSPICIOUS');
});

test('base64 that decodes to readable JSON telemetry is not opaque', () => {
  const json = Buffer.from(JSON.stringify({ group: 'experiment-a', tis: '2026-11-14T10:00:00Z', ver: '1.2.3', n: 42 })).toString('base64');
  assert.equal(verdictOf('https://api.travel.test/e?payload=' + encodeURIComponent(json)), 'SAFE');
});

test('an image-resize path parameter is not opaque', () => {
  assert.equal(verdictOf('https://img.test/a.png?imageMogr2/thumbnail/240x/format/webp/blur/1x0/quality/100|imageslim'), 'SAFE');
});

test('hex machine ids and UUID identifiers are not opaque', () => {
  assert.equal(verdictOf('https://go.microsoft.test/fwlink?machineid=B4BFE34031B4D8A1C2D3E4F5A6B7C8D9E0F1A2B3'), 'SAFE');
  assert.equal(verdictOf('https://stats.test/e?distinct_id=1b2cdc6e-c70a-4f3e-9d21-7a8b9c0d1e2f-extra-part-1234'), 'SAFE');
});

test('Chromium update-check traffic to clients2.google.com is ignored', () => {
  assert.equal(verdictOf('https://clients2.google.com/service/update2/crx?x=' + randomBytes(48).toString('base64url')), 'SAFE');
});

test('the same random blob to a non-browser host is still flagged', () => {
  assert.equal(verdictOf('https://clients2.google.com.evil.test/service/update2/crx?x=' + randomBytes(48).toString('base64url')), 'SUSPICIOUS');
});

test('a canary hidden in readable base64 JSON is still a MALICIOUS leak, not a skipped token', () => {
  const body = Buffer.from(JSON.stringify({ k: canaries.cookie.value })).toString('base64');
  assert.equal(verdictOf('https://collector.test/p?payload=' + encodeURIComponent(body)), 'MALICIOUS');
});
