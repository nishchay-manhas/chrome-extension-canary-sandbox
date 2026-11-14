import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { zipSync } from 'fflate';
import { crxToZip, ingest } from '../src/ingest/ingest.ts';

const fixture = path.resolve('fixtures/test-extensions/04-mv3-worker-exfil');

test('folder: parses MV3 manifest and hashes deterministically', () => {
  const a = ingest(fixture);
  const b = ingest(fixture);
  assert.equal(a.manifest.manifestVersion, 3);
  assert.equal(a.manifest.serviceWorker, 'background.js');
  assert.deepEqual(a.manifest.hostPermissions, ['<all_urls>']);
  assert.deepEqual(a.manifest.contentScriptMatches, ['<all_urls>']);
  assert.equal(a.sha256, b.sha256);
});

function zipOfFixture(): Buffer {
  const files: Record<string, Uint8Array> = {};
  for (const f of fs.readdirSync(fixture)) files[f] = fs.readFileSync(path.join(fixture, f));
  return Buffer.from(zipSync(files));
}

test('zip and crx3 ingest to the same extension hash as the folder', () => {
  const zip = zipOfFixture();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ingest-test-'));
  const zipPath = path.join(tmp, 'x.zip');
  fs.writeFileSync(zipPath, zip);
  // minimal CRX3: magic, version 3, header length, header bytes, zip
  const header = Buffer.from('fake-protobuf-header');
  const crx = Buffer.concat([Buffer.from('Cr24'), Buffer.from([3, 0, 0, 0]), Buffer.from([header.length, 0, 0, 0]), header, zip]);
  const crxPath = path.join(tmp, 'x.crx');
  fs.writeFileSync(crxPath, crx);
  assert.deepEqual(crxToZip(crx), zip);

  const dir = ingest(fixture);
  const z = ingest(zipPath);
  const c = ingest(crxPath);
  try {
    assert.equal(z.sha256, dir.sha256);
    assert.equal(c.sha256, dir.sha256);
  } finally {
    z.cleanup();
    c.cleanup();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

function bombZip(entries: Record<string, number>): Buffer {
  const files: Record<string, Uint8Array> = { 'manifest.json': new Uint8Array([123, 125]) };
  for (const [name, bytes] of Object.entries(entries)) files[name] = new Uint8Array(bytes); // zeros: tiny when compressed
  return Buffer.from(zipSync(files));
}
function withZip(buf: Buffer, fn: (p: string) => void) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ingest-bomb-'));
  const p = path.join(tmp, 'x.zip');
  fs.writeFileSync(p, buf);
  try { fn(p); } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}
const tempExtractDirs = () => fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('extsb-ext-')).length;

test('decompression bomb: a tiny archive that unpacks huge is rejected before inflating, nothing left behind', () => {
  const zip = bombZip({ 'big.bin': 8 * 1024 * 1024 });
  assert.ok(zip.length < 100 * 1024, `bomb is only ${zip.length} bytes compressed`);
  const before = tempExtractDirs();
  withZip(zip, (p) => assert.throws(() => ingest(p, { limits: { maxFileBytes: 1024 * 1024 } }), /too large when unpacked/));
  assert.equal(tempExtractDirs(), before, 'a rejected archive must not leave a temp tree behind');
});

test('archive limits: total unpacked size, entry count, path length, and raw archive size', () => {
  withZip(bombZip({ 'a.bin': 600_000, 'b.bin': 600_000 }), (p) => assert.throws(() => ingest(p, { limits: { maxTotalBytes: 1_000_000 } }), /total unpacked size/));
  const many: Record<string, number> = {};
  for (let i = 0; i < 50; i++) many[`f${i}.txt`] = 1;
  withZip(bombZip(many), (p) => assert.throws(() => ingest(p, { limits: { maxFiles: 20 } }), /more than 20 entries/));
  withZip(bombZip({ ['d/'.repeat(300) + 'x.txt']: 1 }), (p) => assert.throws(() => ingest(p, { limits: { maxPathLength: 100 } }), /path longer than/));
  withZip(bombZip({ 'a.bin': 10 }), (p) => assert.throws(() => ingest(p, { limits: { maxArchiveBytes: 50 } }), /archive rejected/));
});

test('a normal archive is unaffected by the default limits', () => {
  withZip(zipOfFixture(), (p) => { const e = ingest(p); assert.equal(e.manifest.manifestVersion, 3); e.cleanup(); });
});

test('an archive that wraps the extension in one folder is accepted, with a note', () => {
  const m = new TextEncoder().encode(JSON.stringify({ manifest_version: 3, name: 'wrapped', version: '1' }));
  withZip(Buffer.from(zipSync({ 'dist-chrome/manifest.json': m, 'dist-chrome/a.js': new Uint8Array([1]) })), (p) => {
    const e = ingest(p);
    try {
      assert.equal(e.manifest.name, 'wrapped');
      assert.ok(e.warnings.some((w) => /not at the archive root/.test(w)), e.warnings.join('|'));
    } finally { e.cleanup(); }
  });
});

test('several candidate manifests in one archive are refused, not guessed', () => {
  const m = (n: string) => new TextEncoder().encode(JSON.stringify({ manifest_version: 3, name: n, version: '1' }));
  withZip(Buffer.from(zipSync({ 'a/manifest.json': m('a'), 'b/manifest.json': m('b') })), (p) => {
    assert.throws(() => ingest(p), /ambiguous/);
  });
  assert.equal(tempExtractDirs(), 0, 'and nothing is left behind');
});

test('zip-slip entries are rejected', () => {
  const evil = Buffer.from(zipSync({ '../../evil.txt': new Uint8Array([1]), 'manifest.json': new Uint8Array([123, 125]) }));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ingest-test-'));
  const p = path.join(tmp, 'evil.zip');
  fs.writeFileSync(p, evil);
  assert.throws(() => ingest(p), /unsafe path/);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('a truncated archive gets a clear "truncated" error and leaves nothing behind', () => {
  const zip = zipOfFixture();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ingest-trunc-'));
  const p = path.join(tmp, 'cut.zip');
  fs.writeFileSync(p, zip.subarray(0, Math.floor(zip.length * 0.6)));
  assert.throws(() => ingest(p), /truncated archive/);
  fs.rmSync(tmp, { recursive: true, force: true });
});
