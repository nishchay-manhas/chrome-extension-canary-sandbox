import assert from 'node:assert/strict';
import { test } from 'node:test';
import { gzipSync } from 'fflate';
import { findCanaries } from '../src/analyzer/matcher.ts';
import { generateCanaries } from '../src/honey/canary.ts';

const canaries = generateCanaries();
const cookie = canaries.cookie;
const list = Object.values(canaries);
const kinds = (h: Buffer | string) => findCanaries(h, list).map((m) => m.canary.kind);

test('canaries are unique per run', () => {
  const other = generateCanaries();
  for (const k of Object.keys(canaries) as Array<keyof typeof canaries>) assert.notEqual(canaries[k].value, other[k].value);
});

test('plaintext', () => assert.deepEqual(kinds(`a=1&c=${cookie.value}&z=2`), ['cookie']));
test('url-encoded', () => assert.deepEqual(kinds(`q=${encodeURIComponent(canaries.password.value)}`), ['password']));
test('hex', () => assert.deepEqual(kinds(Buffer.from(cookie.value).toString('hex')), ['cookie']));
test('reversed', () => assert.deepEqual(kinds([...cookie.value].reverse().join('')), ['cookie']));
test('json-escaped', () => assert.deepEqual(kinds(JSON.stringify({ p: canaries.password.value })), ['password']));

for (const prefix of ['', 'x', 'xy', 'session=', 'cookie: ']) {
  test(`base64 embedded after prefix ${JSON.stringify(prefix)}`, () => {
    const payload = Buffer.from(`${prefix}${cookie.value};tail`).toString('base64');
    assert.deepEqual(kinds(payload), ['cookie']);
  });
}

test('base64url embedded', () => {
  const payload = Buffer.from(`id:${canaries.jwt.value}|`).toString('base64url');
  assert.ok(kinds(payload).includes('jwt'));
});

test('nested: base64(urlencode(secret))', () => {
  const payload = Buffer.from(encodeURIComponent(`pw=${canaries.password.value}&x=%`)).toString('base64');
  const m = findCanaries(payload, list);
  assert.equal(m.length, 1);
  assert.equal(m[0]!.canary.kind, 'password');
});

test('gzip body', () => {
  const body = Buffer.from(gzipSync(Buffer.from(JSON.stringify({ c: cookie.value }))));
  assert.deepEqual(kinds(body), ['cookie']);
});

test('base64(gzip(secret)) in a query string', () => {
  const z = Buffer.from(gzipSync(Buffer.from(`k=${cookie.value}`))).toString('base64url');
  assert.deepEqual(kinds(`/c?d=${z}`), ['cookie']);
});

test('no false positives on benign data', () => {
  assert.deepEqual(kinds(JSON.stringify({ version: '1.0', locale: 'en-US', id: 'abcdef0123456789' })), []);
  assert.deepEqual(kinds(Buffer.from(JSON.stringify({ version: '1.0' })).toString('base64')), []);
});
