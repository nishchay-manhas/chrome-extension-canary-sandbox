import { saveReport, scan } from '../scan.ts';

const c = {
  red: (s: string) => `\x1b[31m${s}\x1b[0m`,
  yellow: (s: string) => `\x1b[33m${s}\x1b[0m`,
  green: (s: string) => `\x1b[32m${s}\x1b[0m`,
  dim: (s: string) => `\x1b[2m${s}\x1b[0m`,
  bold: (s: string) => `\x1b[1m${s}\x1b[0m`,
};

function usage(): never {
  console.error(`usage: scan <extension folder|.zip|.crx> [--allow-network] [--headed] [--idle <ms>] [--out <dir>]

  Default is SINKHOLE mode: every external request is logged and answered locally; nothing leaves the machine.
  --allow-network   let traffic out (ONLY inside an isolated VM/container)
  --no-time-warp    do not fast-forward virtual time (sleeper extensions will stay dormant)`);
  process.exit(2);
}

const [cmd, target, ...rest] = process.argv.slice(2);
if (cmd !== 'scan' || !target) usage();

const flag = (n: string) => rest.includes(n);
const val = (n: string) => (rest.includes(n) ? rest[rest.indexOf(n) + 1] : undefined);

const report = await scan(target, {
  mode: flag('--allow-network') ? 'allow' : 'sinkhole',
  headless: flag('--headed') ? false : undefined,
  idleMs: val('--idle') ? Number(val('--idle')) : undefined,
  timeWarp: flag('--no-time-warp') ? false : undefined,
});
const file = saveReport(report, val('--out') ?? 'reports');
const a = report.analysis;
const paint = a.verdict === 'MALICIOUS' ? c.red : a.verdict === 'SUSPICIOUS' || a.verdict === 'INCONCLUSIVE' ? c.yellow : c.green;
const m = report.extension.manifest;

console.log(`\n${c.bold(m.name)} v${m.version}  (MV${m.manifestVersion})  sha256:${report.extension.sha256.slice(0, 12)}`);
console.log(`Verdict: ${paint(c.bold(a.verdict))}${a.verdict === 'SAFE' ? c.dim('  (no canary leak observed under this playbook)') : ''}`);
for (const f of a.findings) console.log(`  ${f.severity === 'high' ? c.red('●') : c.yellow('●')} ${f.rule}: ${f.detail}`);
console.log(`External hosts contacted: ${a.externalHosts.join(', ') || 'none'}`);
const cov = report.coverage;
console.log(c.dim(`Sites exercised: ${cov.sitesVisited.join(', ')}  ·  cookies seeded: ${cov.cookiesSeeded}`));
const twr = report.coverage.timeWarp;
console.log(c.dim(twr.enabled ? `Time-Warp: +${Math.round(twr.totalMs / 3600000)}h virtual (workers ${twr.serviceWorkersWarped}/${twr.serviceWorkersTotal})` : 'Time-Warp: off'));
console.log(c.dim(`Browser ${report.environment.browserVersion} · mode ${report.environment.mode} · ${report.environment.durationMs}ms · service worker ${report.coverage.serviceWorkerObserved ? 'observed' : 'not observed'}`));
console.log(c.dim(`Report: ${file}\n`));
process.exit(a.verdict === 'MALICIOUS' ? 1 : a.verdict === 'SUSPICIOUS' ? 3 : a.verdict === 'INCONCLUSIVE' ? 2 : 0);
