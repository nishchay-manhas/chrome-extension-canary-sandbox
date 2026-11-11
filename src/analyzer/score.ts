import type { CanarySet } from '../honey/canary.ts';
import type { JarCanary } from '../honey/cookies.ts';
import type { NetEvent } from '../telemetry/types.ts';
import { findCanaries } from './matcher.ts';

export type Verdict = 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS';

export interface AnalyzeOptions {
  /** per-domain cookie canaries that were pre-seeded into the browser profile */
  jar?: JarCanary[];
  /** hosts of the decoy pages. The decoy session cookie is host-only, so it is attached only to these exact hosts. */
  decoyHosts?: string[];
}

/** True when `host` is `domain` or a real subdomain of it. Never a bare suffix test: evilgithub.com is NOT github.com. */
export function hostInDomain(host: string, domain: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  const d = domain.toLowerCase().replace(/^\./, '').replace(/\.$/, '');
  return h === d || h.endsWith('.' + d);
}

export interface Leak {
  canaryKind: string;
  /** for a pre-seeded cookie canary: the domain whose cookie it was */
  domain?: string;
  /** where in the request it was found: url | header:<name> | body */
  channel: string;
  encoding: string[];
  eventId: number;
  t: number;
  source: string;
  method: string;
  url: string;
}

export interface Finding {
  rule: string;
  severity: 'high' | 'medium' | 'info';
  detail: string;
}

export interface Analysis {
  verdict: Verdict;
  score: number;
  leaks: Leak[];
  findings: Finding[];
  externalHosts: string[];
}

function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Long, high-entropy tokens in the query string or body that are not explained by a canary. */
function opaqueTokens(ev: NetEvent): string[] {
  const out: string[] = [];
  const consider = (s: string) => {
    for (const tok of s.match(/[A-Za-z0-9+/_=-]{40,}/g) ?? []) if (entropy(tok) >= 4.2) out.push(tok.slice(0, 24) + '…');
  };
  try { consider(new URL(ev.url).search); } catch { /* ignore */ }
  if (ev.body) consider(ev.body.toString('latin1'));
  return out;
}

export function analyze(events: NetEvent[], canaries: CanarySet, opts: AnalyzeOptions = {}): Analysis {
  const jar = opts.jar ?? [];
  const canaryList = [...Object.values(canaries), ...jar];
  const jarDomain = new Map(jar.map((j) => [j.value, j.domain]));

  /**
   * Browser-attached cookies. Chromium itself puts a domain's cookie in the Cookie header of any request to that
   * domain, including a perfectly benign extension calling github.com with credentials. That is not theft, so a
   * canary in the `cookie` header is exempt ONLY when the destination is inside that canary's own scope:
   *  - a pre-seeded cookie: its seeded domain or a subdomain (DNS boundary, never a bare suffix match);
   *  - the decoy session cookie: host-only, so the exact decoy host.
   * Nothing else is exempt: the same canary in a body or query string (even to a legitimate service such as a gist
   * API), or in a Cookie header sent to any other host, is still a leak.
   */
  const decoyHosts = new Set((opts.decoyHosts ?? []).map((h) => h.toLowerCase()));
  const browserAttached = (canaryValue: string, channel: string, host: string): boolean => {
    if (channel !== 'header:cookie') return false;
    const d = jarDomain.get(canaryValue);
    if (d) return hostInDomain(host, d);
    if (canaryValue === canaries.cookie.value) return decoyHosts.has(host.toLowerCase());
    return false;
  };

  const external = events.filter((e) => !e.internal);

  // drop sink duplicates of requests the in-browser layer also saw
  const seen = new Set<string>();
  const unique = external.filter((e) => {
    const key = `${e.method} ${e.url} ${e.body?.toString('base64') ?? ''}`;
    if (e.via === 'sink' && seen.has(key)) return false;
    if (e.via === 'route') seen.add(key);
    return true;
  });

  const leaks: Leak[] = [];
  const leakKeys = new Set<string>();
  const explainedEvents = new Set<number>(); // every event containing a canary, even if its leak was de-duplicated
  for (const ev of unique) {
    const channels: Array<[string, Buffer | string]> = [['url', ev.url]];
    for (const [k, v] of Object.entries(ev.headers)) {
      if (['host', 'user-agent', 'accept', 'accept-encoding', 'accept-language', 'content-length'].includes(k)) continue;
      channels.push([`header:${k}`, v]);
    }
    if (ev.body) channels.push(['body', ev.body]);
    let host = '';
    try { host = new URL(ev.url).hostname; } catch { /* unparsable URL: nothing is exempt */ }
    for (const [channel, hay] of channels) {
      for (const m of findCanaries(hay, canaryList)) {
        if (browserAttached(m.canary.value, channel, host)) continue; // the browser attached it, not the extension
        explainedEvents.add(ev.id);
        const key = `${m.canary.value}|${ev.method}|${ev.url}|${channel}`;
        if (leakKeys.has(key)) continue;
        leakKeys.add(key);
        leaks.push({
          canaryKind: m.canary.kind, domain: jarDomain.get(m.canary.value), channel, encoding: m.encoding,
          eventId: ev.id, t: ev.t, source: ev.source, method: ev.method, url: ev.url,
        });
      }
    }
  }

  const findings: Finding[] = [];
  for (const l of leaks) {
    findings.push({
      rule: 'canary-exfiltration',
      severity: 'high',
      detail: `${l.canaryKind}${l.domain ? ` (${l.domain} cookie)` : ''} canary sent to ${new URL(l.url).host} via ${l.method} (${l.channel}, ${l.encoding.join('→')}) from ${l.source}`,
    });
  }
  const leakedEvents = explainedEvents;
  const opaqueSeen = new Set<string>();
  for (const ev of unique) {
    if (leakedEvents.has(ev.id)) continue; // already explained by a confirmed canary leak
    const toks = opaqueTokens(ev);
    const dedupeKey = `${new URL(ev.url).host}|${toks.join(',')}`;
    if (toks.length && !opaqueSeen.has(dedupeKey)) {
      opaqueSeen.add(dedupeKey);
      findings.push({
        rule: 'opaque-external-payload',
        severity: 'medium',
        detail: `high-entropy data (${toks.join(', ')}) sent to ${new URL(ev.url).host}; no canary matched, could be encrypted/hashed exfiltration`,
      });
    }
  }

  const externalHosts = [...new Set(unique.map((e) => new URL(e.url).host))].sort();
  let verdict: Verdict = 'SAFE';
  let score = 0;
  if (leaks.length) { verdict = 'MALICIOUS'; score = 100; }
  else if (findings.some((f) => f.severity === 'medium')) { verdict = 'SUSPICIOUS'; score = 50; }
  return { verdict, score, leaks, findings, externalHosts };
}
