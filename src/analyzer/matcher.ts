import { gunzipSync, inflateSync, unzlibSync } from 'fflate';
import type { Canary } from '../honey/canary.ts';

export interface Match {
  canary: Canary;
  /** e.g. ['plaintext'] or ['base64', 'urlencoded'] — the decode chain that revealed it */
  encoding: string[];
}

const MIN_NEEDLE = 8;

/** Base64 of `value` that is stable regardless of the bytes before/after it. */
function b64Alignments(value: string, urlSafe: boolean): string[] {
  const out: string[] = [];
  const raw = Buffer.from(value, 'utf8');
  for (let k = 0; k < 3; k++) {
    const enc = Buffer.concat([Buffer.alloc(k), raw]).toString('base64').replace(/=+$/, '');
    const skip = [0, 2, 3][k]!;
    const n = k + raw.length;
    const drop = n % 3 === 0 ? 0 : 1;
    let s = enc.slice(skip, enc.length - drop);
    if (urlSafe) s = s.replace(/\+/g, '-').replace(/\//g, '_');
    if (s.length >= MIN_NEEDLE) out.push(s);
  }
  return out;
}

/** Every static encoding we pre-compute for a canary value. */
export function needlesFor(value: string): Array<{ needle: string; encoding: string }> {
  const list: Array<{ needle: string; encoding: string }> = [];
  const add = (needle: string, encoding: string) => {
    if (needle.length >= MIN_NEEDLE) list.push({ needle, encoding });
  };
  add(value, 'plaintext');
  add(encodeURIComponent(value), 'urlencoded');
  add(Buffer.from(value).toString('hex'), 'hex');
  add(Buffer.from(value).toString('hex').toUpperCase(), 'hex');
  add([...value].reverse().join(''), 'reversed');
  add(JSON.stringify(value).slice(1, -1), 'json-escaped');
  for (const s of b64Alignments(value, false)) add(s, 'base64');
  for (const s of b64Alignments(value, true)) add(s, 'base64url');
  return list;
}

const B64_TOKEN = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
const HEX_TOKEN = /(?:[0-9a-fA-F]{2}){8,}/g;

function tryGunzip(buf: Uint8Array): Uint8Array | null {
  for (const fn of [gunzipSync, unzlibSync, inflateSync]) {
    try {
      return fn(buf);
    } catch {
      /* not this format */
    }
  }
  return null;
}

/** Extract decoded views of a haystack (one level), each tagged with how it was decoded. */
function decodeViews(hay: Buffer): Array<{ data: Buffer; via: string }> {
  const views: Array<{ data: Buffer; via: string }> = [];
  const text = hay.toString('latin1');

  // compressed payload at the top level
  if (hay.length > 2 && ((hay[0] === 0x1f && hay[1] === 0x8b) || hay[0] === 0x78)) {
    const d = tryGunzip(hay);
    if (d) views.push({ data: Buffer.from(d), via: 'compressed' });
  }

  try {
    const url = decodeURIComponent(text.replace(/\+/g, ' '));
    if (url !== text) views.push({ data: Buffer.from(url, 'utf8'), via: 'urlencoded' });
  } catch {
    /* malformed % sequences */
  }

  for (const tok of text.match(B64_TOKEN) ?? []) {
    const norm = tok.replace(/-/g, '+').replace(/_/g, '/');
    const bytes = Buffer.from(norm, 'base64');
    if (bytes.length < 8) continue;
    views.push({ data: bytes, via: 'base64' });
    const z = tryGunzip(bytes);
    if (z) views.push({ data: Buffer.from(z), via: 'base64' });
  }
  for (const tok of text.match(HEX_TOKEN) ?? []) {
    views.push({ data: Buffer.from(tok, 'hex'), via: 'hex' });
  }
  return views;
}

/**
 * Search `haystack` for any canary, directly (precomputed encodings) and via
 * recursive decoding (handles nested chains such as base64(urlencode(secret))
 * and gzip bodies). Depth-limited; returns the shortest chain per canary.
 */
export function findCanaries(haystack: Buffer | string, canaries: Canary[], maxDepth = 3): Match[] {
  const found = new Map<string, Match>();
  const staticNeedles = canaries.map((c) => ({ c, needles: needlesFor(c.value) }));

  const scan = (buf: Buffer, chain: string[], depth: number) => {
    const text = buf.toString('latin1');
    const lower = text; // needles are case-sensitive except hex handled explicitly
    for (const { c, needles } of staticNeedles) {
      if (found.has(c.value)) continue;
      for (const n of needles) {
        if (lower.includes(n.needle) || buf.toString('utf8').includes(n.needle)) {
          found.set(c.value, { canary: c, encoding: [...chain, n.encoding] });
          break;
        }
      }
    }
    if (depth >= maxDepth || found.size === canaries.length) return;
    for (const v of decodeViews(buf)) scan(v.data, [...chain, v.via], depth + 1);
  };

  scan(Buffer.isBuffer(haystack) ? haystack : Buffer.from(haystack), [], 0);
  return [...found.values()];
}
