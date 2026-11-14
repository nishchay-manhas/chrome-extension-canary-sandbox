import fs from 'node:fs';
import path from 'node:path';
import { analyze, type Analysis } from './analyzer/score.ts';
import { generateCanaries } from './honey/canary.ts';
import { planTargetsDetailed, type Target } from './honey/targets.ts';
import { ingest, type ManifestInfo } from './ingest/ingest.ts';
import { runExtension, type NetworkMode, type TargetVisit, type TimeWarpOptions, type TimeWarpReport } from './runner/run.ts';
import type { ActionEvent, NetEvent } from './telemetry/types.ts';

export interface ScanOptions {
  mode?: NetworkMode;
  headless?: boolean;
  chromePath?: string;
  idleMs?: number;
  /** fast-forward virtual time to trigger sleeper extensions (default true) */
  timeWarp?: boolean | TimeWarpOptions;
  /** visit decoys for the sites the extension is scoped to (default true). false = generic honey bank only */
  siteTargeting?: boolean;
  /** max decoy pages to visit, including the generic one (default 8) */
  maxTargets?: number;
  /** pre-seed canary cookies for high-value domains (default true) */
  seedCookies?: boolean;
}

export interface ScanReport {
  tool: { name: string; version: string };
  scannedAt: string;
  extension: { path: string; sha256: string; manifest: ManifestInfo; warnings: string[] };
  environment: { browserVersion: string; mode: NetworkMode; durationMs: number };
  analysis: Analysis;
  coverage: {
    sitesVisited: string[];
    /** every decoy page visited, why, and whether an extension content script ran on it */
    visits: TargetVisit[];
    plannedTargets: Target[];
    cookiesSeeded: number;
    canaryKindsExposed: string[];
    serviceWorkerObserved: boolean;
    timeWarp: TimeWarpReport;
    actions: ActionEvent[];
  };
  /** SAFE only means "no leak observed" under this coverage, not proof of absence. */
  caveats: string[];
  timeline: Array<{ t: number; type: 'action' | 'request'; text: string }>;
  events: Array<Omit<NetEvent, 'body'> & { bodyBase64?: string; bodyPreview?: string }>;
}

export async function scan(input: string, opts: ScanOptions = {}): Promise<ScanReport> {
  const ext = ingest(input);
  const canaries = generateCanaries();
  const mode = opts.mode ?? 'sinkhole';
  try {
    const plan = planTargetsDetailed(ext.manifest, ext.dir, { max: opts.siteTargeting === false ? 1 : (opts.maxTargets ?? 30) });
    const targets = plan.targets;
    const run = await runExtension({
      extensionDir: ext.dir, canaries, mode, headless: opts.headless, chromePath: opts.chromePath,
      idleMs: opts.idleMs, expectServiceWorker: !!ext.manifest.serviceWorker, timeWarp: opts.timeWarp,
      targets, seedCookies: opts.seedCookies,
    });
    // "no content script ran" is only meaningful if the extension has content scripts at all
    if (!ext.manifest.contentScripts.length) for (const v of run.visits) v.injected = null;
    const analysis = analyze(run.events, canaries, { jar: run.jarCanaries, decoyHosts: targets.map((t) => t.host) });
    // Chromium no longer runs Manifest V2 extensions. Nothing ran, so "no leak" proves nothing: do not call it SAFE.
    if (ext.manifest.manifestVersion === 2 && analysis.verdict === 'SAFE' && !run.visits.some((v) => v.injected)) {
      analysis.verdict = 'INCONCLUSIVE';
      analysis.findings.push({
        rule: 'not-exercised',
        severity: 'info',
        detail: 'Manifest V2 extension: this Chromium build does not run MV2 extensions and no content script was observed, so its code was never exercised. Scan it with an MV2-capable Chromium or review it statically.',
      });
    }

    const timeline = [
      ...run.actions.map((a) => ({ t: a.t, type: 'action' as const, text: `${a.kind}: ${a.detail}` })),
      ...run.events.filter((e) => !e.internal).map((e) => ({
        t: e.t, type: 'request' as const, text: `[${e.source}] ${e.method} ${e.url}`,
      })),
    ].sort((a, b) => a.t - b.t);

    const tw = run.timeWarp;
    const caveats = [
      'Dynamic analysis only observes behaviour that was triggered. SAFE means no canary leak was observed under this playbook, not that the extension is benign.',
    ];
    const hosts = [...new Set(run.visits.map((v) => v.host))];
    const specific = targets.filter((t) => t.reason !== 'default');
    if (!specific.length) {
      caveats.push(
        'Only the generic decoy was exercised (the manifest has no site-specific scope). Extensions that act only on hostnames hidden in code or fetched from a server may have stayed dormant.',
      );
    } else {
      caveats.push(
        `Visited ${hosts.length} decoy site(s) served under their real hostnames: ${hosts.join(', ')}. Neutral lookalike pages, not copies of the real sites: extensions that verify page content, call the real site's API, or need a real logged-in account may not trigger.`,
      );
      const injectable = run.visits.filter((v) => v.reason === 'content_script');
      if (injectable.length && injectable.every((v) => v.injected === false)) {
        caveats.push('The extension is scoped to these sites in its manifest, but no content script was observed running on any decoy page: it may be gated on something the decoy lacks.');
      }
    }
    if (run.visits.some((v) => v.reason === 'code_hint')) {
      caveats.push('Some pages were chosen from hostnames found in the extension code (hints only; not all extension code reveals its targets).');
    }
    caveats.push(...plan.notes);
    caveats.push('Remote-config targets (an extension that fetches its site list from a server) cannot be elicited: the sinkhole answers every external request with an empty reply.');
    if (run.cookiesSeeded) caveats.push(`${run.cookiesSeeded} canary cookies were pre-seeded for high-value domains, so extensions that read the cookie jar without visiting a page are also exercised.`);
    if (!tw.enabled) {
      caveats.push('Time-Warp was OFF: time-delayed (sleeper) behaviour was not triggered, so a dormant extension looks clean.');
    } else {
      caveats.push(
        `Time-Warp advanced virtual time by up to ${Math.round(tw.totalMs / 3600000)}h in the service worker, content scripts and page main world. ` +
          'Not covered: remote-config sleepers that wait for a server answer, real calendar/timezone checks beyond Date, scripts injected at runtime with chrome.scripting, and extensions that detect the instrumentation.',
      );
      if (ext.manifest.serviceWorker && tw.serviceWorkersWarped === 0) {
        caveats.push('The service worker did not respond to Time-Warp (restarted or unreachable): worker-side sleepers may not have fired.');
      }
    }
    if (ext.manifest.manifestVersion === 3 && !run.serviceWorkerSeen) caveats.push('MV3 service worker was not observed; background activity may be missing.');
    if (mode === 'allow') caveats.push('Run in ALLOW mode: traffic left the sandbox. Use only inside an isolated VM/container.');
    caveats.push(...ext.warnings);

    return {
      tool: { name: 'ext-sandbox', version: '0.1.0' },
      scannedAt: new Date().toISOString(),
      extension: { path: path.resolve(input), sha256: ext.sha256, manifest: ext.manifest, warnings: ext.warnings },
      environment: { browserVersion: run.browserVersion, mode, durationMs: run.durationMs },
      analysis,
      coverage: {
        sitesVisited: hosts,
        visits: run.visits,
        plannedTargets: targets,
        cookiesSeeded: run.cookiesSeeded,
        canaryKindsExposed: ['cookie', 'password', 'email', 'localstorage', 'jwt', ...(run.visits.some((v) => v.category === 'wallet') ? ['wallet_seed', 'clipboard'] : []), ...(run.visits.some((v) => v.category === 'aichat') ? ['conversation'] : [])],
        serviceWorkerObserved: run.serviceWorkerSeen,
        timeWarp: tw,
        actions: run.actions,
      },
      caveats,
      timeline,
      events: run.events.map(({ body, ...rest }) => ({
        ...rest,
        bodyBase64: body?.toString('base64'),
        bodyPreview: body ? body.toString('utf8').slice(0, 200) : undefined,
      })),
    };
  } finally {
    ext.cleanup();
  }
}

export function saveReport(report: ScanReport, dir = 'reports'): string {
  fs.mkdirSync(dir, { recursive: true });
  const safe = report.extension.manifest.name.replace(/[^a-z0-9]+/gi, '-').toLowerCase() || 'extension';
  const file = path.join(dir, `${safe}-${report.extension.sha256.slice(0, 8)}-${Date.now()}.json`);
  fs.writeFileSync(file, JSON.stringify(report, null, 2));
  return file;
}
