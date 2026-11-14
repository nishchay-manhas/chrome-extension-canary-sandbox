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
  // A complete ZIP ends with an end-of-central-directory record. Without one the file is cut off (typically an
  // incomplete download) and cannot be unpacked reliably; say so instead of the opaque "invalid zip data".
  const tail = zip.subarray(Math.max(0, zip.length - 65557));
  if (tail.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06])) < 0) {
    throw new Error('truncated archive: no ZIP end-of-central-directory record (incomplete download or damaged file); re-download it');
  }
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

/**
 * Chrome stores localized names as "__MSG_key__", with the text in _locales/<lang>/messages.json. Resolve it so reports
 * show a real name. Falls back to the raw token if the locale file is missing or malformed; never throws.
 */
export function resolveMessage(dir: string, raw: string, defaultLocale?: string): string {
  const m = /^__MSG_(.+)__$/.exec(raw);
  if (!m) return raw;
  const key = m[1]!;
  const locales = [defaultLocale, 'en', 'en_US', 'en_GB'].filter((x): x is string => !!x);
  for (const loc of locales) {
    try {
      const msgs = JSON.parse(fs.readFileSync(path.join(dir, '_locales', loc, 'messages.json'), 'utf8').replace(/^﻿/, ''));
      // message keys are case-insensitive in Chrome
      const hit = Object.keys(msgs).find((k) => k.toLowerCase() === key.toLowerCase());
      const text = hit ? msgs[hit]?.message : undefined;
      if (typeof text === 'string' && text.trim()) return text.trim();
    } catch { /* try the next locale */ }
  }
  return raw;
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
      name: resolveMessage(dir, String(m.name ?? ''), m.default_locale),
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
  const extraWarnings: string[] = [];
  if (!fs.existsSync(path.join(dir, 'manifest.json'))) {
    // Release archives often wrap the extension in one folder (e.g. "dist-chrome/"). Accept exactly one manifest.json
    // within two levels; refuse to guess if there are several (an archive could ship decoy extensions).
    const found = findManifests(dir, 2);
    if (found.length === 1) {
      extraWarnings.push(`manifest.json found in "${path.relative(dir, found[0]!) || '.'}", not at the archive root`);
      dir = found[0]!;
    } else {
      cleanup();
      throw new Error(
        found.length === 0
          ? 'manifest.json not found at extension root'
          : `manifest.json is ambiguous: ${found.length} candidates (${found.slice(0, 3).map((f) => path.relative(abs, f) || '.').join(', ')})`,
      );
    }
  }
  const { info, warnings } = parseManifest(dir);
  return { dir, sha256: hashDir(dir), manifest: info, warnings: [...extraWarnings, ...warnings], cleanup };
}

/** Directories (up to `depth` levels below `root`, root excluded) that contain a manifest.json */
function findManifests(root: string, depth: number): string[] {
  const out: string[] = [];
  const walk = (d: string, left: number) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (!e.isDirectory() || e.name === 'node_modules' || e.name === '__MACOSX') continue;
      const p = path.join(d, e.name);
      if (fs.existsSync(path.join(p, 'manifest.json'))) out.push(p);
      else if (left > 1) walk(p, left - 1);
    }
  };
  walk(root, depth);
  return out;
}
