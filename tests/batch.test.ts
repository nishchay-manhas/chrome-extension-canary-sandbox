import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { zipSync } from 'fflate';
import { discover, toCsv, type BatchRow } from '../src/batch.ts';

const m = new TextEncoder().encode('{"manifest_version":3,"name":"x","version":"1"}');

test('discover: finds archives and unpacked extensions, names an archive after its folder, ignores noise', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'batch-disc-'));
  try {
    fs.mkdirSync(path.join(root, 'alpha')); fs.writeFileSync(path.join(root, 'alpha', 'ext-1.2.3.zip'), zipSync({ 'manifest.json': m }));
    fs.mkdirSync(path.join(root, 'beta')); fs.writeFileSync(path.join(root, 'beta', 'manifest.json'), m); fs.writeFileSync(path.join(root, 'beta', 'inner.zip'), 'ignored: beta is already an unpacked extension');
    fs.writeFileSync(path.join(root, 'loose.crx'), 'x');
    fs.mkdirSync(path.join(root, 'node_modules')); fs.writeFileSync(path.join(root, 'node_modules', 'skip.zip'), 'x');
    fs.writeFileSync(path.join(root, 'notes.txt'), 'x');
    const found = discover(root).map((i) => i.name);
    assert.deepEqual(found, ['alpha', 'beta', 'loose']);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('toCsv: quotes cells, survives commas and quotes, includes failed rows', () => {
  const rows: BatchRow[] = [
    { name: 'a, "b"', path: 'p', ok: true, verdict: 'SAFE', score: 0, leaks: [], findings: [], externalHosts: ['x.test'], manifestVersion: 3, permissions: ['storage', 'tabs'], decoyPages: 2, contentScriptRan: '1/2', serviceWorkerObserved: true, scanMs: 1234 },
    { name: 'broken', path: 'p', ok: false, error: 'manifest.json not found', scanMs: 5 },
  ];
  const lines = toCsv(rows).split('\n');
  assert.equal(lines.length, 3);
  assert.match(lines[1]!, /^"a, ""b""","true","SAFE"/);
  assert.match(lines[2]!, /"broken","false"/);
  assert.match(lines[2]!, /manifest\.json not found/);
});
