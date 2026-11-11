import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  type ContentScriptEntry, contentScriptApplies, expandEntry, expandPattern, globToRegExp, matchesPattern, parsePattern,
} from '../src/ingest/matchpatterns.ts';

const entry = (o: Partial<ContentScriptEntry>): ContentScriptEntry => ({
  matches: [], excludeMatches: [], includeGlobs: [], excludeGlobs: [], allFrames: false, world: 'ISOLATED',
  runAt: 'document_idle', matchOriginAsFallback: false, ...o,
});

test('parse: valid and invalid patterns', () => {
  assert.equal(parsePattern('<all_urls>'), 'all_urls');
  assert.deepEqual(parsePattern('https://*.example.com/*'), { scheme: 'https', host: '*.example.com', port: undefined, path: '/*' });
  assert.deepEqual(parsePattern('http://localhost:8080/a*'), { scheme: 'http', host: 'localhost', port: '8080', path: '/a*' });
  assert.equal(parsePattern('https://*.example.*/*'), null, 'wildcard TLD is invalid');
  assert.equal(parsePattern('https://foo*.com/*'), null, 'wildcard must be a leading label');
  assert.equal(parsePattern('https://example.com'), null, 'path is required');
  assert.equal(parsePattern('javascript://x/'), null);
});

test('match: scheme, host wildcard, bare domain, subdomain depth', () => {
  const p = 'https://*.example.com/*';
  assert.ok(matchesPattern(p, 'https://www.example.com/'));
  assert.ok(matchesPattern(p, 'https://example.com/'), '*.d also matches the bare domain');
  assert.ok(matchesPattern(p, 'https://a.b.example.com/x?y=1'));
  assert.ok(!matchesPattern(p, 'http://www.example.com/'), 'scheme must match');
  assert.ok(!matchesPattern(p, 'https://notexample.com/'), 'must not match on a suffix without a dot boundary');
  assert.ok(!matchesPattern(p, 'https://example.com.evil.org/'));
});

test('match: * scheme is http+https only; <all_urls>; ports; paths', () => {
  assert.ok(matchesPattern('*://x.test/*', 'http://x.test/a'));
  assert.ok(matchesPattern('*://x.test/*', 'https://x.test/a'));
  assert.ok(!matchesPattern('*://x.test/*', 'ftp://x.test/a'));
  assert.ok(matchesPattern('<all_urls>', 'https://anything.example/'));
  assert.ok(!matchesPattern('<all_urls>', 'chrome://settings/'));
  assert.ok(matchesPattern('http://localhost:8080/*', 'http://localhost:8080/a'));
  assert.ok(!matchesPattern('http://localhost:8080/*', 'http://localhost:9090/a'));
  assert.ok(matchesPattern('http://localhost/*', 'http://localhost:9090/a'), 'no port in pattern = any port');
  assert.ok(matchesPattern('https://x.test/account/*', 'https://x.test/account/settings?tab=1'));
  assert.ok(!matchesPattern('https://x.test/account/*', 'https://x.test/other'));
  assert.ok(matchesPattern('https://x.test/foo*bar', 'https://x.test/fooXYZbar'));
});

test('globs: * any run, ? exactly one char, anchored', () => {
  assert.ok(globToRegExp('https://???.example.com/foo/*').test('https://abc.example.com/foo/x'));
  assert.ok(!globToRegExp('https://???.example.com/foo/*').test('https://abcd.example.com/foo/x'));
  assert.ok(globToRegExp('*login*').test('https://a.test/login?x'));
  assert.ok(!globToRegExp('a.b').test('axb'), 'dot is literal');
});

test('content script filtering: matches, exclude_matches, include_globs, exclude_globs', () => {
  const e = entry({
    matches: ['https://*.bank.test/*'],
    excludeMatches: ['https://*.bank.test/public/*'],
    includeGlobs: ['*login*', '*account*'],
    excludeGlobs: ['*logout*'],
  });
  assert.ok(contentScriptApplies(e, 'https://www.bank.test/login'));
  assert.ok(contentScriptApplies(e, 'https://www.bank.test/my/account'));
  assert.ok(!contentScriptApplies(e, 'https://www.bank.test/home'), 'include_globs not satisfied');
  assert.ok(!contentScriptApplies(e, 'https://www.bank.test/public/login'), 'exclude_matches wins');
  assert.ok(!contentScriptApplies(e, 'https://www.bank.test/login/logout'), 'exclude_globs wins');
});

test('expand: wildcard subdomain -> www + bare + login-ish hosts, all verified', () => {
  const urls = expandPattern('https://*.examplebank.com/*');
  assert.ok(urls.includes('https://www.examplebank.com/'));
  assert.ok(urls.includes('https://examplebank.com/'));
  for (const u of urls) assert.ok(matchesPattern('https://*.examplebank.com/*', u), u);
});

test('expand: exact host, port, path wildcards, http stays http except HSTS TLDs', () => {
  assert.deepEqual(expandPattern('https://secure.pay.test:8443/checkout/*'), ['https://secure.pay.test:8443/checkout/']);
  assert.deepEqual(expandPattern('http://plain.test/*'), ['http://plain.test/', 'http://plain.test/login']);
  assert.deepEqual(expandPattern('http://thing.dev/*'), ['https://thing.dev/', 'https://thing.dev/login'], 'HSTS-preloaded TLD must use https');
  assert.deepEqual(expandPattern('https://x.test/a*b'), ['https://x.test/axb']);
});

test('expand: nothing for <all_urls>, host *, file, chrome', () => {
  assert.deepEqual(expandPattern('<all_urls>'), []);
  assert.deepEqual(expandPattern('*://*/*'), []);
  assert.deepEqual(expandPattern('file:///*'), []);
  assert.deepEqual(expandPattern('chrome://settings/*'), []);
});

test('expandEntry drops candidates the entry would not inject on', () => {
  const e = entry({ matches: ['https://*.bank.test/*'], excludeMatches: ['https://www.bank.test/*'] });
  const urls = expandEntry(e);
  assert.ok(!urls.some((u) => u.startsWith('https://www.bank.test')), 'www is excluded');
  assert.ok(urls.includes('https://bank.test/'));
});
