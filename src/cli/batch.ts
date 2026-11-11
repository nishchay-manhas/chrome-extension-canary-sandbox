import { batchScan, discover, saveBatch, type BatchRow } from '../batch.ts';

const [, , dir, ...rest] = process.argv; // invoked as: tsx src/cli/batch.ts <folder> [--concurrency N] [--no-time-warp]
const flag = (n: string) => rest.includes(n);
const val = (n: string) => (rest.includes(n) ? rest[rest.indexOf(n) + 1] : undefined);

if (!dir) {
  console.error('usage: batch <folder of extensions (.zip/.crx/unpacked)> [--concurrency N] [--no-time-warp] [--out <dir>]');
  process.exit(2);
}

const items = discover(dir);
console.log(`found ${items.length} extension(s) under ${dir}`);
const started = Date.now();
const rows = await batchScan(items, {
  concurrency: val('--concurrency') ? Number(val('--concurrency')) : 2,
  scan: { timeWarp: flag('--no-time-warp') ? false : undefined },
  reportsDir: val('--out') ?? 'reports',
  onDone: (r: BatchRow, done, total) =>
    console.log(`[${done}/${total}] ${r.name.padEnd(26)} ${(r.ok ? r.verdict! : 'ERROR').padEnd(10)} ${r.ok ? `${r.leaks!.length} leak(s)` : r.error}  (${Math.round((r.scanMs ?? 0) / 1000)}s)`),
});
const files = saveBatch(rows, val('--out') ?? 'reports');
const counts = rows.reduce<Record<string, number>>((a, r) => { const k = r.ok ? r.verdict! : 'ERROR'; a[k] = (a[k] ?? 0) + 1; return a; }, {});
console.log(`\ndone in ${Math.round((Date.now() - started) / 1000)}s  ${JSON.stringify(counts)}\n${files.json}\n${files.csv}`);
process.exit(0);
