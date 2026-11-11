import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { unzipSync } from 'fflate';
import type { ContentScriptEntry } from './matchpatterns.ts';

export interface ManifestInfo {
  manifestVersion: number;
  name: string;
  version: string;
  permissions: string[];
  hostPermissions: string[];
  contentScriptMatches: string[];
  /** every content_scripts entry with its exclusions/globs, needed to decide which pages wake the extension */
  contentScripts: ContentScriptEntry[];
  serviceWorker?: string;
  backgroundScripts?: string[];
  popup?: string;
}

export interface IngestedExtension {
  dir: string;
  sha256: string;
  manifest: ManifestInfo;
  warnings: string[];
  cleanup: () => void;
}

/** Strip a CRX2/CRX3 header and return the embedded ZIP bytes. */
export function crxToZip(buf: Buffer): Buffer {
  if (buf.subarray(0, 4).toString('latin1') !== 'Cr24') throw new Error('not a CRX file');
  const version = buf.readUInt32LE(4);
  if (version === 3) return buf.subarray(12 + buf.readUInt32LE(8));
  if (version === 2) return buf.subarray(16 + buf.readUInt32LE(8) + buf.readUInt32LE(12));
  throw new Error(`unsupported CRX version ${version}`);
}

/**
 * Archives are the tool's main UNTRUSTED input and are unpacked on the analyst's machine before any sandbox exists,
 * so they get hard limits. fflate honours declared sizes (verified: a header that lies about its size cannot make it
 * produce more than the declared amount), so checking declared sizes in `filter` rejects a bomb before inflating it.
 */
export interface ArchiveLimits {
  maxArchiveBytes: number;
  maxFiles: number;
  maxFileBytes: number;
  maxTotalBytes: number;
  maxPathLength: number;
}
const MB = 1024 * 1024;
export const DEFAULT_ARCHIVE_LIMITS: ArchiveLimits = {
  maxArchiveBytes: 200 * MB,
  maxFiles: 10_000,
  maxFileBytes: 100 * MB,
  maxTotalBytes: 300 * MB,
  maxPathLength: 500,
};

export class ArchiveLimitError extends Error {
  constructor(message: string) {
    super(`archive rejected: ${message}`);
    this.name = 'ArchiveLimitError';
  }
}

function extractZip(zip: Buffer, outDir: string, limits: ArchiveLimits): void {
  if (zip.length > limits.maxArchiveBytes) throw new ArchiveLimitError(`archive is ${zip.length} bytes (limit ${limits.maxArchiveBytes})`);
  let count = 0;
  let total = 0;
  const files = unzipSync(new Uint8Array(zip), {
    filter: (f) => {
      count++;
      total += f.originalSize;
      if (count > limits.maxFiles) throw new ArchiveLimitError(`more than ${limits.maxFiles} entries`);
      if (f.name.length > limits.maxPathLength) throw new ArchiveLimitError(`entry path longer than ${limits.maxPathLength} characters`);
      if (f.originalSize > limits.maxFileBytes) throw new ArchiveLimitError(`entry "${f.name.slice(0, 80)}" is too large when unpacked (${f.originalSize} bytes, limit ${limits.maxFileBytes})`);
      if (total > limits.maxTotalBytes) throw new ArchiveLimitError(`total unpacked size exceeds ${limits.maxTotalBytes} bytes`);
      return true;
    },
  });
  const root = path.resolve(outDir);
  for (const [name, data] of Object.entries(files)) {
    if (name.endsWith('/')) continue;
    const target = path.resolve(root, name);
    // zip-slip guard: never write outside outDir
    if (target !== root && !target.startsWith(root + path.sep)) {
      throw new Error(`unsafe path in archive: ${name}`);
    }
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, data);
  }
}

function hashDir(dir: string): string {
  const h = createHash('sha256');
  const walk = (d: string) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else {
        h.update(path.relative(dir, p).replace(/\\/g, '/'));
        h.update(fs.readFileSync(p));
      }
    }
  };
  walk(dir);
  return h.digest('hex');
}

export function parseManifest(dir: string): { info: ManifestInfo; warnings: string[] } {
  const warnings: string[] = [];
  const raw = fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8').replace(/^﻿/, '');
  const m = JSON.parse(raw);
  const mv = Number(m.manifest_version);
  const cs: any[] = Array.isArray(m.content_scripts) ? m.content_scripts : [];
  const hostPerms: string[] = [...(m.host_permissions ?? [])];
  const perms: string[] = [];
  for (const p of m.permissions ?? []) (/[:*]/.test(String(p)) ? hostPerms : perms).push(String(p));
  if (mv === 2) warnings.push('Manifest V2: current Chromium may refuse to load it; results can be incomplete.');
  const action = m.action ?? m.browser_action ?? m.page_action;
  return {
    info: {
      manifestVersion: mv,
      name: String(m.name ?? ''),
      version: String(m.version ?? ''),
      permissions: [...new Set([...perms, ...(m.optional_permissions ?? [])])],
      hostPermissions: [...new Set(hostPerms)],
      contentScriptMatches: [...new Set(cs.flatMap((c) => c.matches ?? []))],
      contentScripts: cs.map((c) => ({
        matches: [...(c.matches ?? [])].map(String),
        excludeMatches: [...(c.exclude_matches ?? [])].map(String),
        includeGlobs: [...(c.include_globs ?? [])].map(String),
        excludeGlobs: [...(c.exclude_globs ?? [])].map(String),
        allFrames: !!c.all_frames,
        world: c.world === 'MAIN' ? 'MAIN' : 'ISOLATED',
        runAt: String(c.run_at ?? 'document_idle'),
        matchOriginAsFallback: !!c.match_origin_as_fallback,
      })),
      serviceWorker: m.background?.service_worker,
      backgroundScripts: m.background?.scripts,
      popup: action?.default_popup,
    },
    warnings,
  };
}

/** Accepts an unpacked folder, .zip or .crx. Archives are extracted to a temp dir. */
export function ingest(input: string, opts: { limits?: Partial<ArchiveLimits> } = {}): IngestedExtension {
  const limits: ArchiveLimits = { ...DEFAULT_ARCHIVE_LIMITS, ...opts.limits };
  const abs = path.resolve(input);
  if (!fs.existsSync(abs)) throw new Error(`not found: ${abs}`);
  let dir = abs;
  let cleanup = () => {};
  if (fs.statSync(abs).isFile()) {
    const size = fs.statSync(abs).size;
    if (size > limits.maxArchiveBytes) throw new ArchiveLimitError(`file is ${size} bytes (limit ${limits.maxArchiveBytes})`);
    const buf = fs.readFileSync(abs);
    const zip = buf.subarray(0, 4).toString('latin1') === 'Cr24' ? crxToZip(buf) : buf;
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'extsb-ext-'));
    const made = dir;
    cleanup = () => fs.rmSync(made, { recursive: true, force: true });
    try {
      extractZip(zip, dir, limits);
    } catch (e) {
      cleanup(); // never leave a half-extracted (possibly hostile) tree behind
      throw e;
    }
  }
  if (!fs.existsSync(path.join(dir, 'manifest.json'))) {
    cleanup();
    throw new Error('manifest.json not found at extension root');
  }
  const { info, warnings } = parseManifest(dir);
  return { dir, sha256: hashDir(dir), manifest: info, warnings, cleanup };
}
