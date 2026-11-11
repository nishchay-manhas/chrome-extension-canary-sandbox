import fs from 'node:fs';
import path from 'node:path';
import { saveReport, scan, type ScanOptions, type ScanReport } from './scan.ts';

export interface BatchItem {
  name: string;
  path: string;
}

export interface BatchRow {
  name: string;
  path: string;
  ok: boolean;
  error?: string;
  sha256?: string;
  extName?: string;
  extVersion?: string;
  manifestVersion?: number;
  verdict?: string;
  score?: number;
  leaks?: Array<{ kind: string; domain?: string; channel: string; source: string; host: string; encoding: string }>;
  findings?: string[];
  externalHosts?: string[];
  permissions?: string[];
  hostPermissions?: string[];
  decoyPages?: number;
  contentScriptRan?: string;
  serviceWorkerObserved?: boolean;
  caveats?: string[];
  scanMs?: number;
  reportFile?: string;
}

/** Archives and unpacked folders under `dir` (depth <= 2). The item name is the folder that holds an archive. */
export function discover(dir: string): BatchItem[] {
  const root = path.resolve(dir);
  const items: BatchItem[] = [];
  const walk = (d: string, depth: number) => {
    const entries = fs.readdirSync(d, { withFileTypes: true });
    if (fs.existsSync(path.join(d, 'manifest.json'))) {
      items.push({ name: path.basename(d), path: d });
      return; // an unpacked extension: do not descend into it
    }
    for (const e of entries) {
      const p = path.join(d, e.name);
      if (e.isFile() && /\.(zip|crx)$/i.test(e.name)) {
        items.push({ name: d === root ? e.name.replace(/\.(zip|crx)$/i, '') : path.basename(d), path: p });
      } else if (e.isDirectory() && depth < 2 && e.name !== 'node_modules') walk(p, depth + 1);
    }
  };
  walk(root, 0);
  return items.sort((a, b) => a.name.localeCompare(b.name));
}

function summarize(item: BatchItem, r: ScanReport, ms: number, reportFile?: string): BatchRow {
  const m = r.extension.manifest;
  const inj = r.coverage.visits.filter((v) => v.injected !== null);
  return {
    name: item.name, path: item.path, ok: true,
    sha256: r.extension.sha256, extName: m.name, extVersion: m.version, manifestVersion: m.manifestVersion,
    verdict: r.analysis.verdict, score: r.analysis.score,
    leaks: r.analysis.leaks.map((l) => ({
      kind: l.canaryKind, domain: l.domain, channel: l.channel, source: l.source,
      host: (() => { try { return new URL(l.url).host; } catch { return l.url; } })(), encoding: l.encoding.join('>'),
    })),
    findings: r.analysis.findings.map((f) => `${f.rule}: ${f.detail}`),
    externalHosts: r.analysis.externalHosts,
    permissions: m.permissions, hostPermissions: m.hostPermissions,
    decoyPages: new Set(r.coverage.visits.map((v) => v.host)).size,
    contentScriptRan: inj.length ? `${inj.filter((v) => v.injected).length}/${inj.length}` : 'n/a',
    serviceWorkerObserved: r.coverage.serviceWorkerObserved,
    caveats: r.caveats, scanMs: ms, reportFile,
  };
}

/** Scan every item with a small worker pool. One failing extension never stops the batch. */
export async function batchScan(
  items: BatchItem[],
  opts: { concurrency?: number; scan?: ScanOptions; reportsDir?: string; onDone?: (row: BatchRow, done: number, total: number) => void } = {},
): Promise<BatchRow[]> {
  const rows: BatchRow[] = new Array(items.length);
  let next = 0;
  let done = 0;
  const worker = async () => {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      const item = items[i]!;
      const t0 = Date.now();
      let row: BatchRow;
      try {
        const r = await scan(item.path, opts.scan);
        const file = saveReport(r, opts.reportsDir ?? 'reports');
        row = summarize(item, r, Date.now() - t0, file);
      } catch (e: any) {
        row = { name: item.name, path: item.path, ok: false, error: String(e?.message ?? e).split('\n')[0], scanMs: Date.now() - t0 };
      }
      rows[i] = row;
      opts.onDone?.(row, ++done, items.length);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, opts.concurrency ?? 2) }, worker));
  return rows;
}

const csvCell = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;

export function toCsv(rows: BatchRow[]): string {
  const head = ['name', 'ok', 'verdict', 'score', 'leaks', 'leak_kinds', 'leak_destinations', 'findings', 'external_hosts', 'mv', 'permissions', 'decoy_pages', 'content_script_ran', 'service_worker', 'scan_ms', 'error'];
  const lines = [head.join(',')];
  for (const r of rows) {
    lines.push([
      r.name, r.ok, r.verdict, r.score, r.leaks?.length ?? 0, [...new Set(r.leaks?.map((l) => l.domain ? `${l.kind}:${l.domain}` : l.kind))].join(' '),
      [...new Set(r.leaks?.map((l) => l.host))].join(' '), r.findings?.length ?? 0, r.externalHosts?.length ?? 0, r.manifestVersion,
      r.permissions?.join(' '), r.decoyPages, r.contentScriptRan, r.serviceWorkerObserved, r.scanMs, r.error,
    ].map(csvCell).join(','));
  }
  return lines.join('\n');
}

export function saveBatch(rows: BatchRow[], dir = 'reports'): { json: string; csv: string } {
  fs.mkdirSync(dir, { recursive: true });
  const stamp = Date.now();
  const json = path.join(dir, `batch-${stamp}.json`);
  const csv = path.join(dir, `batch-${stamp}.csv`);
  const counts = rows.reduce<Record<string, number>>((a, r) => { const k = r.ok ? r.verdict! : 'ERROR'; a[k] = (a[k] ?? 0) + 1; return a; }, {});
  fs.writeFileSync(json, JSON.stringify({ generatedAt: new Date().toISOString(), counts, rows }, null, 2));
  fs.writeFileSync(csv, toCsv(rows));
  return { json, csv };
}
