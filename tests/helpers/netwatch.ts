/**
 * OS-level observer (Windows): samples the TCP connections owned by OUR Chromium processes, independently of the
 * browser and of Playwright. Catches background services and vectors the probe extension doesn't know about.
 * Best-effort: it samples every ~150ms, so very short-lived connections can be missed. The tripwires remain the
 * hard check; this is a supplementary, independent signal.
 */
import { spawn } from 'node:child_process';

export interface Remote {
  address: string;
  port: number;
  state: string;
}

export interface NetWatch {
  stop: () => Promise<Remote[]>;
}

export function startNetWatch(exeDirs: string[]): NetWatch | undefined {
  if (process.platform !== 'win32') return undefined;
  const dirs = exeDirs.map((d) => `'${d.replace(/'/g, "''")}'`).join(',');
  const script = `
$dirs = @(${dirs})
while ($true) {
  $ids = @(Get-Process -Name chrome -ErrorAction SilentlyContinue | Where-Object { $p = $_.Path; $p -and ($dirs | Where-Object { $p.StartsWith($_, 'OrdinalIgnoreCase') }) } | ForEach-Object { $_.Id })
  if ($ids.Count -gt 0) {
    Get-NetTCPConnection -OwningProcess $ids -ErrorAction SilentlyContinue |
      Where-Object { $_.RemoteAddress -notin @('0.0.0.0', '::') } |
      ForEach-Object { 'TCP|' + $_.RemoteAddress + '|' + $_.RemotePort + '|' + $_.State }
  }
  Start-Sleep -Milliseconds 150
}`;
  const child = spawn('powershell', ['-NoProfile', '-NonInteractive', '-Command', script], { stdio: ['ignore', 'pipe', 'ignore'] });
  // Never let the watcher outlive the test process, even if a test throws before calling stop().
  const kill = () => { try { child.kill(); } catch { /* already gone */ } };
  process.once('exit', kill);
  child.unref();
  (child.stdout as unknown as { unref?: () => void }).unref?.();
  const hardStop = setTimeout(kill, 240000); // absolute upper bound
  hardStop.unref();
  const seen = new Map<string, Remote>();
  let buf = '';
  child.stdout.on('data', (d) => {
    buf += d.toString();
    const lines = buf.split(/\r?\n/);
    buf = lines.pop() ?? '';
    for (const l of lines) {
      const [kind, address, port, state] = l.trim().split('|');
      if (kind === 'TCP' && address && port) seen.set(`${address}|${port}`, { address, port: Number(port), state: state ?? '' });
    }
  });
  return {
    stop: async () => {
      await new Promise((r) => setTimeout(r, 400)); // let a last sample land
      kill();
      clearTimeout(hardStop);
      return [...seen.values()];
    },
  };
}
