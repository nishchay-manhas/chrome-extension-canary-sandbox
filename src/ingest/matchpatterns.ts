/**
 * Chrome extension match patterns: parse, match, and expand into concrete URLs.
 * Spec: https://developer.chrome.com/docs/extensions/develop/concepts/match-patterns
 *
 * The expander exists so the sandbox can visit pages an extension is *scoped to*; every candidate it produces is
 * verified with the same matcher, including exclude_matches and include/exclude globs.
 */

export interface ParsedPattern {
  /** '*' (http+https), 'http', 'https', 'file', 'ftp' */
  scheme: string;
  /** '*', '*.example.com' or an exact host (empty for file://) */
  host: string;
  /** undefined = any port */
  port?: string;
  path: string;
}

export interface ContentScriptEntry {
  matches: string[];
  excludeMatches: string[];
  includeGlobs: string[];
  excludeGlobs: string[];
  allFrames: boolean;
  world: 'ISOLATED' | 'MAIN';
  runAt: string;
  matchOriginAsFallback: boolean;
}

const SCHEMES = new Set(['*', 'http', 'https', 'file', 'ftp']);

export function parsePattern(p: string): ParsedPattern | 'all_urls' | null {
  if (p === '<all_urls>') return 'all_urls';
  const m = /^(\*|https?|file|ftp):\/\/([^/]*)(\/.*)$/.exec(p);
  if (!m || !SCHEMES.has(m[1]!)) return null;
  let host = m[2]!;
  let port: string | undefined;
  const pm = /^(.*):(\*|\d+)$/.exec(host);
  if (pm) {
    host = pm[1]!;
    port = pm[2] === '*' ? undefined : pm[2];
  }
  if (m[1] === 'file') return { scheme: 'file', host: '', path: m[3]! };
  if (host === '') return null;
  // wildcard rules: only '*' alone or a leading '*.'
  if (host.includes('*') && host !== '*' && !/^\*\.[^*]+$/.test(host)) return null;
  return { scheme: m[1]!, host: host.toLowerCase(), port, path: m[3]! };
}

/** Chrome globs (include_globs/exclude_globs): `*` = any run, `?` = exactly one char. Anchored, whole URL. */
export function globToRegExp(glob: string): RegExp {
  const re = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${re}$`, 's');
}

const defaultPort = (scheme: string) => (scheme === 'https' ? '443' : scheme === 'http' ? '80' : '');

export function matchesPattern(pattern: string, urlStr: string): boolean {
  const pp = parsePattern(pattern);
  if (pp === null) return false;
  let url: URL;
  try { url = new URL(urlStr); } catch { return false; }
  const scheme = url.protocol.replace(':', '');
  if (pp === 'all_urls') return ['http', 'https', 'file'].includes(scheme);
  if (pp.scheme === '*' ? !(scheme === 'http' || scheme === 'https') : pp.scheme !== scheme) return false;
  if (scheme !== 'file') {
    const host = url.hostname.toLowerCase();
    if (pp.host === '*') { /* any */ }
    else if (pp.host.startsWith('*.')) {
      const base = pp.host.slice(2);
      if (host !== base && !host.endsWith('.' + base)) return false;
    } else if (host !== pp.host) return false;
    if (pp.port !== undefined && (url.port || defaultPort(scheme)) !== pp.port) return false;
  }
  // path pattern is matched against path + query (fragment ignored), `*` = any run
  const target = scheme === 'file' ? url.pathname : url.pathname + url.search;
  return globToRegExp(pp.path).test(target);
}

export function contentScriptApplies(entry: ContentScriptEntry, url: string): boolean {
  if (!entry.matches.some((p) => matchesPattern(p, url))) return false;
  if (entry.excludeMatches.some((p) => matchesPattern(p, url))) return false;
  if (entry.includeGlobs.length && !entry.includeGlobs.some((g) => globToRegExp(g).test(url))) return false;
  if (entry.excludeGlobs.some((g) => globToRegExp(g).test(url))) return false;
  return true;
}

/** TLDs on the HSTS preload list wholesale: http:// to these is upgraded by Chrome before any request. */
const HSTS_TLDS = new Set(['dev', 'app', 'page', 'foo', 'chrome', 'google', 'new', 'day', 'bank', 'insurance']);
const tld = (host: string) => host.split('.').pop() ?? '';

/** Subdomains tried for `*.domain` patterns, in priority order. */
export const SUBDOMAIN_GUESSES = ['www', '', 'login', 'secure', 'accounts', 'app', 'mail'];

function fillPath(path: string): string[] {
  // `*` in the middle becomes a filler segment; trailing `/*` also yields a login-ish page
  const filled = path.replace(/\*/g, 'x');
  const out = new Set<string>();
  if (path === '/*' || path.endsWith('/*')) {
    const base = path.slice(0, -1); // keep trailing slash
    out.add(base);
    if (base === '/') out.add('/login');
  } else {
    out.add(filled);
  }
  return [...out];
}

export interface ExpandOptions {
  /** max concrete hosts per wildcard-subdomain pattern */
  maxSubdomains?: number;
}

/** Candidate concrete URLs for ONE match pattern (unverified against exclusions: see expandEntry). */
export function expandPattern(pattern: string, opts: ExpandOptions = {}): string[] {
  const pp = parsePattern(pattern);
  if (pp === null || pp === 'all_urls') return [];
  if (pp.scheme === 'file' || pp.scheme === 'ftp') return [];
  if (pp.host === '*') return [];
  const maxSub = opts.maxSubdomains ?? 3;
  let hosts: string[];
  if (pp.host.startsWith('*.')) {
    const base = pp.host.slice(2);
    hosts = SUBDOMAIN_GUESSES.slice(0, maxSub).map((s) => (s ? `${s}.${base}` : base));
  } else hosts = [pp.host];
  const out: string[] = [];
  for (const host of hosts) {
    let scheme = pp.scheme === '*' ? 'https' : pp.scheme;
    if (scheme === 'http' && HSTS_TLDS.has(tld(host))) scheme = 'https';
    const port = pp.port && pp.port !== defaultPort(scheme) ? `:${pp.port}` : '';
    for (const p of fillPath(pp.path)) out.push(`${scheme}://${host}${port}${p}`);
  }
  return out;
}

/** Concrete URLs that would actually trigger this content-script entry (exclusions and globs honoured). */
export function expandEntry(entry: ContentScriptEntry, opts: ExpandOptions = {}): string[] {
  const out = new Set<string>();
  for (const p of entry.matches) for (const u of expandPattern(p, opts)) if (contentScriptApplies(entry, u)) out.add(u);
  return [...out];
}
