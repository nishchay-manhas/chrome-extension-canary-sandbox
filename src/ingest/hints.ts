/**
 * Hostname hints from extension source: string literals that look like hostnames. This is how runtime-gated
 * extensions (injected everywhere, but acting only on a hardcoded target list) can still be woken up.
 *
 * HINTS ONLY: noisy on obfuscated code, blind to remote-config target lists and to anything computed at runtime,
 * and an extension's own collector domain can show up here too, which is why the sandbox never treats a hinted host
 * as trusted. Ranking is by CONTEXT, not frequency: real bundles repeat vendor domains hundreds of times, while a
 * target list is a handful of strings next to a hostname check.
 */
import fs from 'node:fs';
import path from 'node:path';

const TLDS = 'com|net|org|io|co|app|dev|ai|xyz|info|biz|bank|finance|exchange|crypto|wallet|pro|online|site|top|ru|cn|br|uk|de|fr|jp|example|test';
// inside quotes or after '//' , followed by a quote, path, port, query or fragment
const RE = new RegExp(`(?:["'\`]|//)((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:${TLDS}))(?=["'\`/:?#])`, 'gi');

// A host used as the destination of a network call is an ENDPOINT (often the extension's own collector), not a site
// it targets. Visiting it as a "target" wastes time and is the one place a hint is most likely to be the attacker.
const ENDPOINT_RES = [
  /(?:fetch|sendBeacon|WebSocket|EventSource|importScripts)\s*\(\s*["'`](?:https?|wss?):\/\/([^/"'`:?#\s]+)/gi,
  /\.open\(\s*["'][A-Za-z]+["']\s*,\s*["'`]https?:\/\/([^/"'`:?#\s]+)/gi,
  /\.src\s*=\s*["'`]https?:\/\/([^/"'`:?#\s]+)/gi,
];

/** Code that compares or matches a hostname: strong evidence that a nearby host literal is a TARGET. */
// (deliberately NOT `===`, `.test(` or `some(`: those appear everywhere in minified library code)
const GATE_CONTEXT = /location\s*\.\s*(?:host|hostname|href|origin)|\.hostname\b|\.host\b|\.endsWith\(|\.includes\(|\.indexOf\(|\.match\(/;

const IGNORE_SUFFIXES = [
  // standards, docs, package hosts
  'w3.org', 'schema.org', 'whatwg.org', 'ietf.org', 'xmlns.com', 'purl.org', 'apache.org', 'mozilla.org', 'mozilla.com',
  'mozilla.net', 'nodejs.org', 'npmjs.org', 'npmjs.com', 'github.com', 'githubusercontent.com', 'localhost', 'honey.test',
  'example.com', 'example.org', 'example.net',
  // Google/Chrome infrastructure
  'googleapis.com', 'gstatic.com', 'chrome.google.com', 'clients2.google.com', 'developer.chrome.com',
  'google-analytics.com', 'googletagmanager.com', 'doubleclick.net',
  // CDNs and hosting commonly embedded in bundles
  'cloudflare.com', 'cdnjs.com', 'jsdelivr.net', 'unpkg.com', 'cloudfront.net', 'amazonaws.com', 'azureedge.net',
  'firebaseio.com', 'firebaseapp.com', 'herokuapp.com', 'vercel.app', 'netlify.app', 'fontawesome.com', 'bootstrapcdn.com',
  'typekit.net', 'jquery.com', 'jquery.org', 'reactjs.org', 'vuejs.org', 'angular.io',
  // analytics, error tracking, support and payments SDK strings that sit inside third-party libraries
  'sentry.io', 'sentry-cdn.com', 'bugsnag.com', 'datadoghq.com', 'newrelic.com', 'nr-data.net', 'mixpanel.com',
  'amplitude.com', 'segment.io', 'segment.com', 'hotjar.com', 'fullstory.com', 'logrocket.com', 'intercom.io',
  'intercom.com', 'zendesk.com', 'crisp.chat', 'stripe.com', 'slack.com', 'facebook.net', 'fbcdn.net', 'twimg.com',
];
const SCAN_EXT = new Set(['.js', '.mjs', '.cjs', '.html', '.htm', '.json']);

export interface HintLimits {
  maxFiles: number;
  maxFileBytes: number;
  maxTotalBytes: number;
}
export const DEFAULT_HINT_LIMITS: HintLimits = { maxFiles: 400, maxFileBytes: 8_000_000, maxTotalBytes: 24_000_000 };

export interface SkippedFile {
  file: string;
  bytes: number;
  reason: 'file too large' | 'scan budget exhausted' | 'file limit reached';
}

export interface HintScan {
  /** best target candidates first */
  hints: string[];
  scanned: { files: number; bytes: number };
  /** anything that was NOT read: a hostile extension can hide its target list there, so this is reported */
  skipped: SkippedFile[];
}

const ignored = (h: string) => IGNORE_SUFFIXES.some((s) => h === s || h.endsWith('.' + s));

/** Heuristic: big, few line breaks = a bundler's output, where most strings belong to third-party libraries. */
const looksBundled = (text: string) => text.length > 200_000 && text.length / (text.split('\n').length || 1) > 400;

export function scanHostHints(dir: string, limits: Partial<HintLimits> = {}): HintScan {
  const lim = { ...DEFAULT_HINT_LIMITS, ...limits };
  // Ranking = (how target-like the BEST single occurrence is) + (a small, capped bonus for repetition).
  // Frequency alone must never decide: real bundles repeat vendor hosts thousands of times.
  const bestContext = new Map<string, number>();
  const bare = new Map<string, number>();
  const endpointUses = new Map<string, number>();
  const plainUses = new Map<string, number>();
  const skipped: SkippedFile[] = [];
  let files = 0;
  let bytes = 0;

  const walk = (d: string) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) {
        if (e.name === 'node_modules' || e.name === '_locales') continue;
        walk(p);
        continue;
      }
      if (!SCAN_EXT.has(path.extname(e.name).toLowerCase()) || e.name.startsWith('__tw') || e.name.startsWith('__orig_')) continue;
      const size = fs.statSync(p).size;
      const rel = path.relative(dir, p).replace(/\\/g, '/');
      if (files >= lim.maxFiles) { skipped.push({ file: rel, bytes: size, reason: 'file limit reached' }); continue; }
      if (size > lim.maxFileBytes) { skipped.push({ file: rel, bytes: size, reason: 'file too large' }); continue; }
      if (bytes + size > lim.maxTotalBytes) { skipped.push({ file: rel, bytes: size, reason: 'scan budget exhausted' }); continue; }
      files++;
      bytes += size;
      const text = fs.readFileSync(p, 'utf8');
      const bundled = looksBundled(text);
      for (const m of text.matchAll(RE)) {
        const h = m[1]!.toLowerCase();
        if (ignored(h)) continue;
        plainUses.set(h, (plainUses.get(h) ?? 0) + 1);
        const at = m.index!;
        const window = text.slice(Math.max(0, at - 160), at + m[0].length + 160);
        const gate = GATE_CONTEXT.test(window); // sits next to a hostname comparison
        const before = text.slice(Math.max(0, at - 6), at).trimEnd().slice(-1);
        const after = text.slice(at + m[0].length + 1, at + m[0].length + 8).trimStart()[0];
        const inList = (before === '[' || before === ',') && (after === ',' || after === ']'); // element of a string list
        // a hostname check AND list membership together is what a target list looks like
        const ctx = (gate ? 3 : 0) + (inList ? 2 : 0) + (gate && inList ? 3 : 0);
        const weighted = bundled ? ctx * 0.5 : ctx; // inside a bundler's output most strings are third-party
        if (weighted > (bestContext.get(h) ?? 0)) bestContext.set(h, weighted);
        bare.set(h, (bare.get(h) ?? 0) + (bundled ? 0.125 : 0.5));
      }
      for (const re of ENDPOINT_RES) {
        for (const m of text.matchAll(re)) {
          const h = m[1]!.toLowerCase();
          endpointUses.set(h, (endpointUses.get(h) ?? 0) + 1);
        }
      }
    }
  };
  walk(dir);

  const hints = [...bare.keys()]
    // keep a host only if it appears somewhere other than as a network-call destination
    .filter((h) => (plainUses.get(h) ?? 0) - (endpointUses.get(h) ?? 0) > 0)
    .map((h) => [h, Math.min(bare.get(h) ?? 0, 1.5) + (bestContext.get(h) ?? 0)] as const)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([h]) => h);
  return { hints, scanned: { files, bytes }, skipped };
}

export function extractHostHints(dir: string, limits: Partial<HintLimits> = {}): string[] {
  return scanHostHints(dir, limits).hints;
}
