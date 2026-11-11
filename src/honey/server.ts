import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { CanarySet } from './canary.ts';
import { categorize, decoyResponse } from './pages.ts';

export const HONEY_SUFFIX = '.honey.test';
export const BANK_HOST = `bank${HONEY_SUFFIX}`;

export interface SinkRecord {
  method: string;
  host: string;
  url: string;
  headers: Record<string, string>;
  body: Buffer;
}

export interface HoneyServer {
  port: number;
  close: () => Promise<void>;
}

export function isHoneyHost(host: string): boolean {
  return host === 'honey.test' || host.endsWith(HONEY_SUFFIX);
}

/**
 * One local server plays two roles, keyed by Host header:
 *  - *.honey.test  -> decoy sites seeded with this scan's canaries (same templates the in-browser route uses)
 *  - anything else -> SINK: records the request and returns a synthetic 200.
 * Chromium is pointed at this port both as a host-resolver target and as its HTTP proxy, so even traffic fired
 * before our in-browser hooks attach cannot leave the machine.
 */
export async function startHoneyServer(
  canaries: CanarySet,
  onSink: (r: SinkRecord) => void,
  /** current virtual-time offset, so decoy pages start their clock shim already warped */
  getWarpOffsetMs: () => number = () => 0,
): Promise<HoneyServer> {
  const server = http.createServer((req, res) => {
    // When used as the browser's proxy, request targets are absolute URIs; otherwise origin-form.
    const rawUrl = req.url ?? '/';
    const absolute = /^https?:\/\//i.test(rawUrl);
    let host = String(req.headers.host ?? '').split(':')[0]!.toLowerCase();
    if (absolute) {
      try { host = new URL(rawUrl).hostname.toLowerCase(); } catch { /* keep Host header */ }
    }
    const chunks: Buffer[] = [];
    req.on('data', (d) => chunks.push(d));
    req.on('end', () => {
      if (isHoneyHost(host)) {
        const url = new URL(rawUrl, 'http://x');
        const d = decoyResponse({
          category: categorize(host), host, method: req.method ?? 'GET', pathname: url.pathname, canaries, secure: false,
          warpOffsetMs: getWarpOffsetMs(),
        });
        res.writeHead(d.status, d.headers).end(d.body);
        return;
      }
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) headers[k] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
      onSink({ method: req.method ?? 'GET', host, url: absolute ? rawUrl : `http://${host}${rawUrl}`, headers, body: Buffer.concat(chunks) });
      res.writeHead(200, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
      res.end('{}');
    });
  });
  // HTTPS and WebSocket traffic arrives as CONNECT tunnels. We never open them: record the target, refuse.
  server.on('connect', (req, socket) => {
    const target = req.url ?? '';
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) headers[k] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
    onSink({ method: 'CONNECT', host: target.split(':')[0] ?? '', url: `tcp://${target}`, headers, body: Buffer.alloc(0) });
    socket.on('error', () => {});
    socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
  });
  server.on('clientError', (_e, socket) => socket.destroy());
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  return { port, close: () => new Promise<void>((r) => server.close(() => r())) };
}
