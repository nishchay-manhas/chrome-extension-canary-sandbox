import { MIN_TARGET_SCORE, scanHostHints, type HintLimits } from '../ingest/hints.ts';
import type { ManifestInfo } from '../ingest/ingest.ts';
import { expandEntry, expandPattern } from '../ingest/matchpatterns.ts';
import { BANK_HOST } from './server.ts';
import { categorize, type Category } from './pages.ts';

export type TargetReason = 'default' | 'content_script' | 'host_permission' | 'code_hint';

export interface Target {
  url: string;
  host: string;
  category: Category;
  reason: TargetReason;
}

export interface PlanOptions {
  /** total pages to visit including the default decoy */
  max?: number;
  /** subdomain guesses per wildcard pattern */
  maxSubdomains?: number;
  /** limits for the code-hostname scan (defaults are generous; mainly for tests) */
  hintLimits?: Partial<HintLimits>;
}

export interface Plan {
  targets: Target[];
  /** things the analyst should know about how the plan was made (e.g. files that could not be scanned) */
  notes: string[];
}

const rank: Record<TargetReason, number> = { default: 0, content_script: 1, host_permission: 2, code_hint: 3 };

/**
 * Pages worth visiting so a site-scoped extension wakes up, most certain first:
 *  1. the default generic decoy (always)
 *  2. concrete URLs its content_scripts would inject on (exclusions and globs honoured)
 *  3. hosts in host_permissions (background logic such as tabs.onUpdated may act there)
 *  4. hostnames found as string literals in its code (runtime-gated extensions)
 * Broad patterns (<all_urls>, *://*\/*) add nothing: the default decoy already covers them.
 */
export function planTargets(manifest: ManifestInfo, extDir: string, opts: PlanOptions = {}): Target[] {
  return planTargetsDetailed(manifest, extDir, opts).targets;
}

/**
 * High-value real-world sites always visited regardless of the extension's manifest.
 * Aligned with SEEDS in cookies.ts so every pre-seeded domain also gets a page visit.
 * Content-script stealers that read document.cookie need a page load to trigger;
 * jar-stealers (chrome.cookies.getAll) are covered by seedCookies() even without a visit.
 */
export const REAL_DEFAULT_TARGETS: Target[] = [
  { url: 'https://mail.google.com/',          host: 'mail.google.com',          category: 'webmail', reason: 'default' },
  { url: 'https://facebook.com/',             host: 'facebook.com',             category: 'social',  reason: 'default' },
  { url: 'https://instagram.com/',            host: 'instagram.com',            category: 'social',  reason: 'default' },
  { url: 'https://coinbase.com/',             host: 'coinbase.com',             category: 'wallet',  reason: 'default' },
  { url: 'https://binance.com/',              host: 'binance.com',              category: 'wallet',  reason: 'default' },
  { url: 'https://paypal.com/',               host: 'paypal.com',               category: 'login',   reason: 'default' },
  { url: 'https://amazon.com/',               host: 'amazon.com',               category: 'login',   reason: 'default' },
  { url: 'https://github.com/',               host: 'github.com',               category: 'login',   reason: 'default' },
  { url: 'https://linkedin.com/',             host: 'linkedin.com',             category: 'social',  reason: 'default' },
  { url: 'https://x.com/',                    host: 'x.com',                    category: 'social',  reason: 'default' },
  { url: 'https://twitter.com/',              host: 'twitter.com',              category: 'social',  reason: 'default' },
  { url: 'https://outlook.live.com/',         host: 'outlook.live.com',         category: 'webmail', reason: 'default' },
  { url: 'https://login.microsoftonline.com/', host: 'login.microsoftonline.com', category: 'login', reason: 'default' },
  { url: 'https://chatgpt.com/', host: 'chatgpt.com', category: 'aichat', reason: 'default' },
  { url: 'https://claude.ai/', host: 'claude.ai', category: 'aichat', reason: 'default' },
  { url: 'https://gemini.google.com/', host: 'gemini.google.com', category: 'aichat', reason: 'default' },
];

export function planTargetsDetailed(manifest: ManifestInfo, extDir: string, opts: PlanOptions = {}): Plan {
  const notes: string[] = [];
  const max = opts.max ?? 30; // 17 defaults + room for an extension's own scoped sites
  // Default sites are always included first, but still respect the cap so { max: N } tests stay predictable.
  const defaults: Target[] = [
    { url: `http://${BANK_HOST}/`, host: BANK_HOST, category: 'login', reason: 'default' },
    ...REAL_DEFAULT_TARGETS,
  ];
  const targets: Target[] = defaults.slice(0, max);
  const seen = new Set(targets.map((t) => t.url));
  const seenHosts = new Set(targets.map((t) => t.host));
  const add = (url: string, reason: TargetReason) => {
    let u: URL;
    try { u = new URL(url); } catch { return; }
    if (!/^https?:$/.test(u.protocol)) return;
    if (seen.has(u.href)) return;
    // Weaker signals must not duplicate a host we already visit (e.g. a hostname literal in the code that is the
    // same host as a manifest-scoped target, but over a scheme we do not serve).
    if ((reason === 'host_permission' || reason === 'code_hint') && seenHosts.has(u.hostname)) return;
    seen.add(u.href);
    seenHosts.add(u.hostname);
    targets.push({ url: u.href, host: u.hostname, category: categorize(u.hostname), reason });
  };

  const candidates: Array<{ url: string; reason: TargetReason }> = [];
  // interleave patterns so one wildcard-heavy entry cannot crowd out the others
  const perEntry = manifest.contentScripts.map((e) => expandEntry(e, { maxSubdomains: opts.maxSubdomains }));
  for (let i = 0; perEntry.some((l) => i < l.length); i++) {
    for (const l of perEntry) if (i < l.length) candidates.push({ url: l[i]!, reason: 'content_script' });
  }
  // host permissions are usually the extension's own API endpoints: one page per host, at most 2 hosts
  const permHosts = new Set<string>();
  for (const hp of manifest.hostPermissions) {
    const u = expandPattern(hp, { maxSubdomains: 1 })[0];
    if (!u) continue;
    const host = new URL(u).hostname;
    if (permHosts.has(host) || permHosts.size >= 2) continue;
    permHosts.add(host);
    candidates.push({ url: u, reason: 'host_permission' });
  }
  const hintScan = scanHostHints(extDir, opts.hintLimits);
  // in a data-driven extension (hundreds of hostnames in rule lists) only a host next to a hostname comparison counts
  const eligible = hintScan.scored.filter((x) => x.score >= MIN_TARGET_SCORE && (!hintScan.dataDriven || x.gate));
  for (const s of eligible.slice(0, 4)) candidates.push({ url: `https://${s.host}/`, reason: 'code_hint' });
  if (hintScan.dataDriven) {
    notes.push(
      `The extension carries ${hintScan.scored.length} distinct hostnames (rule/filter data), so a hostname alone was not treated as a target: ` +
        `only hostnames next to a hostname comparison were. An extension could hide a target among that data.`,
    );
  }
  if (hintScan.dataFiles.length) {
    const ex = hintScan.dataFiles.slice(0, 2).map((d) => `${d.file} (${d.distinctHosts} hostnames)`).join(', ');
    notes.push(
      `Hostnames in ${hintScan.dataFiles.length} data-heavy file(s) (${ex}${hintScan.dataFiles.length > 2 ? ', ...' : ''}) were treated as rule lists and ` +
        'strongly down-weighted as targets. An extension could hide a target list among many hostnames in such a file.',
    );
  }
  if (hintScan.skipped.length) {
    const big = hintScan.skipped.slice(0, 3).map((s) => `${s.file} (${(s.bytes / 1e6).toFixed(1)}MB, ${s.reason})`).join(', ');
    notes.push(
      `${hintScan.skipped.length} file(s) were NOT scanned for hostnames (${big}${hintScan.skipped.length > 3 ? ', ...' : ''}). ` +
        'An extension can hide its target list in an oversized file, so treat code-derived targets as incomplete.',
    );
  }

  candidates.sort((a, b) => rank[a.reason] - rank[b.reason]); // stable: keeps interleaving within a reason
  for (const c of candidates) {
    if (targets.length >= max) break;
    add(c.url, c.reason);
  }
  return { targets, notes };
}
