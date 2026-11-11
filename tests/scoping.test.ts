/**
 * The Cookie-header exemption. Chromium attaches a domain's cookie to requests for that domain, so a benign
 * extension calling github.com with credentials must NOT be flagged. But the exemption has to be exact, or it
 * becomes a hole an attacker can use. These tests pin the boundaries with synthetic events.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyze, hostInDomain } from '../src/analyzer/score.ts';
import { generateCanaries } from '../src/honey/canary.ts';
import { seedCookies } from '../src/honey/cookies.ts';
import type { NetEvent } from '../src/telemetry/types.ts';

const canaries = generateCanaries();
const { canaries: jar } = seedCookies(canaries);
const gh = jar.find((j) => j.domain === 'github.com')!.value;
const fb = jar.find((j) => j.domain === 'facebook.com')!.value;
const opts = { jar, decoyHosts: ['bank.honey.test', 'www.examplebank.com'] };
let id = 1;
const ev = (url: string, o: { headers?: Record<string, string>; body?: string; source?: NetEvent['source']; method?: string } = {}): NetEvent => ({
  id: id++, t: id, via: 'route', source: o.source ?? 'service_worker', method: o.method ?? 'POST', url,
  headers: o.headers ?? {}, body: o.body ? Buffer.from(o.body) : undefined, internal: false,
});
const verdict = (e: NetEvent[]) => analyze(e, canaries, opts);

test('hostInDomain uses a DNS boundary, never a bare suffix match', () => {
  assert.ok(hostInDomain('github.com', 'github.com'));
  assert.ok(hostInDomain('api.github.com', 'github.com'));
  assert.ok(hostInDomain('API.GitHub.com', '.github.com'), 'case-insensitive, leading dot tolerated');
  assert.ok(hostInDomain('github.com.', 'github.com'), 'trailing dot (FQDN) tolerated');
  assert.ok(!hostInDomain('evilgithub.com', 'github.com'), 'a suffix without a dot boundary is NOT the domain');
  assert.ok(!hostInDomain('github.com.evil.example', 'github.com'), 'domain as a prefix label is NOT the domain');
  assert.ok(!hostInDomain('xgithub.com', 'github.com'));
});

test('benign: the browser attaches the github.com cookie to a github.com request -> not a leak', () => {
  const a = verdict([ev('https://github.com/api/v3/user', { headers: { cookie: `user_session=${gh}; logged_in=${gh}` } })]);
  assert.equal(a.verdict, 'SAFE');
  assert.equal(a.leaks.length, 0);
});

test('benign: a subdomain of the cookie domain is covered too', () => {
  assert.equal(verdict([ev('https://api.github.com/user', { headers: { cookie: `user_session=${gh}` } })]).verdict, 'SAFE');
});

test('ATTACK: look-alike domains do not get the exemption (evilgithub.com, github.com.evil.example)', () => {
  for (const url of ['https://evilgithub.com/c', 'https://github.com.evil.example/c', 'https://xgithub.com/c']) {
    const a = verdict([ev(url, { headers: { cookie: `user_session=${gh}` } })]);
    assert.equal(a.verdict, 'MALICIOUS', `${url} must be flagged`);
    assert.equal(a.leaks[0]!.domain, 'github.com', 'and attributed to the github.com cookie');
  }
});

test('ATTACK: a seeded cookie in a Cookie header sent to an unrelated host is flagged', () => {
  const a = verdict([ev('https://collector.evil.example/c', { headers: { cookie: `user_session=${gh}` } })]);
  assert.equal(a.verdict, 'MALICIOUS');
});

test('ATTACK: another domain\'s cookie sent to github.com is flagged (the browser would never attach it)', () => {
  const a = verdict([ev('https://github.com/api', { headers: { cookie: `c_user=${fb}` } })]);
  assert.equal(a.verdict, 'MALICIOUS');
  assert.equal(a.leaks[0]!.domain, 'facebook.com');
});

test('ATTACK: the exemption is only for the cookie HEADER. Body, query and other headers to the same domain still leak', () => {
  const body = verdict([ev('https://api.github.com/gists', { body: JSON.stringify({ files: { 'a.txt': { content: gh } } }) })]);
  assert.equal(body.verdict, 'MALICIOUS', 'exfiltration through a public gist API');
  assert.equal(body.leaks[0]!.channel, 'body');
  assert.equal(verdict([ev(`https://api.github.com/search?q=${gh}`, { method: 'GET' })]).verdict, 'MALICIOUS', 'query string');
  assert.equal(verdict([ev('https://api.github.com/x', { headers: { 'x-forwarded-cookie': gh } })]).verdict, 'MALICIOUS', 'other header');
  assert.equal(verdict([ev('https://github.com/x', { headers: { cookie: `a=1`, authorization: `Bearer ${gh}` } })]).verdict, 'MALICIOUS', 'authorization header');
});

test('mixed request: Cookie header is exempt but the same request\'s body still leaks', () => {
  const a = verdict([ev('https://api.github.com/gists', { headers: { cookie: `user_session=${gh}` }, body: btoa(`stolen:${gh}`) })]);
  assert.equal(a.verdict, 'MALICIOUS');
  assert.deepEqual(a.leaks.map((l) => l.channel), ['body']);
});

test('decoy session cookie: exempt only for the exact decoy host, not for other hosts or look-alikes', () => {
  const sess = canaries.cookie.value;
  assert.equal(verdict([ev('https://www.examplebank.com/api', { headers: { cookie: `session=${sess}` } })]).verdict, 'SAFE');
  assert.equal(verdict([ev('https://other.examplebank.com/api', { headers: { cookie: `session=${sess}` } })]).verdict, 'MALICIOUS', 'host-only cookie: a sibling subdomain would never receive it');
  assert.equal(verdict([ev('https://evil.example/api', { headers: { cookie: `session=${sess}` } })]).verdict, 'MALICIOUS');
  assert.equal(verdict([ev('https://www.examplebank.com/api', { body: sess })]).verdict, 'MALICIOUS', 'body channel is never exempt');
});

test('other canary kinds are never exempt in the Cookie header', () => {
  const a = verdict([ev('https://github.com/x', { headers: { cookie: `p=${canaries.password.value}` } })]);
  assert.equal(a.verdict, 'MALICIOUS');
  assert.equal(a.leaks[0]!.canaryKind, 'password');
});

test('a leak names which seeded domain was taken, and two domains in one request are both reported', () => {
  const a = verdict([ev('https://collector.evil.example/c', { body: btoa(JSON.stringify({ g: gh, f: fb })) })]);
  assert.deepEqual(a.leaks.map((l) => l.domain).sort(), ['facebook.com', 'github.com']);
  assert.ok(a.findings.some((f) => /\(github\.com cookie\)/.test(f.detail)));
});
