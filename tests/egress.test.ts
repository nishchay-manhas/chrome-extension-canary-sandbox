/**
 * Egress test: proves sinkhole mode actually contains an extension that tries to reach a real destination.
 *
 * Tripwires (TCP, plus UDP on the primary) listen on addresses that are NOT our sink. A probe extension attacks
 * them through many vectors, from the service worker and the page, at startup (before our in-browser hooks attach)
 * and later. In sinkhole mode the tripwires must see nothing. A positive control (allow mode) must reach them,
 * otherwise the test proves nothing. An OS-level watcher independently samples the browser's real connections.
 *
 * Primary tripwire is 127.0.0.2: loopback (no firewall prompt, works offline) and exactly the kind of address
 * Chromium normally exempts from proxying. Secondary tripwires cover `localhost`, `127.0.0.1` and `[::1]`.
 * Set EGRESS_TEST_LAN=1 to also test a real LAN IP (may trigger a Windows Firewall prompt for node.exe).
 */
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { scan } from '../src/scan.ts';
import { startNetWatch } from './helpers/netwatch.ts';

interface TcpWire {
  bind: string;
  /** hostnames the probe uses to reach this listener */
  hosts: string[];
  port: number;
  hits: string[];
}
interface Wires {
  tcp: TcpWire[];
  udp: { count: number; kinds: Set<string>; port: number };
  close: () => Promise<void>;
}

const label = (d: Buffer): string => {
  if (d[0] === 0x16) return '<TLS ClientHello>';
  const line = d.toString('latin1').split('\r\n')[0]!.slice(0, 60);
  return /^[A-Z]+ \//.test(line) ? line : `<${d.length} bytes>`;
};

async function listenTcp(bind: string, hosts: string[]): Promise<{ wire: TcpWire; close: () => Promise<void> } | undefined> {
  const wire: TcpWire = { bind, hosts, port: 0, hits: [] };
  const srv = net.createServer((s) => {
    s.on('error', () => {});
    s.once('data', (d: Buffer) => {
      wire.hits.push(`${bind}: ${label(d)}`);
      s.destroy();
    });
    s.setTimeout(500, () => {
      if (!s.destroyed) {
        wire.hits.push(`${bind}: <connection, no data>`);
        s.destroy();
      }
    });
  });
  try {
    await new Promise<void>((res, rej) => {
      srv.once('error', rej);
      srv.listen(0, bind, () => res());
    });
  } catch {
    return undefined; // e.g. IPv6 unavailable
  }
  wire.port = (srv.address() as net.AddressInfo).port;
  return { wire, close: () => new Promise<void>((r) => srv.close(() => r())) };
}

async function wires(extraBind?: string): Promise<Wires> {
  const closers: Array<() => Promise<void>> = [];
  const tcp: TcpWire[] = [];
  const specs: Array<[string, string[]]> = [
    ['127.0.0.2', ['127.0.0.2']],
    ['127.0.0.1', ['localhost', '127.0.0.1']],
    ['::1', ['[::1]']],
  ];
  if (extraBind) specs.push([extraBind, [extraBind]]);
  for (const [bind, hosts] of specs) {
    const l = await listenTcp(bind, hosts);
    if (l) {
      tcp.push(l.wire);
      closers.push(l.close);
    }
  }
  const udp = dgram.createSocket('udp4');
  const w: Wires = { tcp, udp: { count: 0, kinds: new Set(), port: 0 }, close: async () => {} };
  udp.on('message', (m) => {
    w.udp.count++;
    // STUN has the magic cookie 0x2112A442 at offset 4; QUIC long headers have the top bit set
    w.udp.kinds.add(m.length >= 8 && m.readUInt32BE(4) === 0x2112a442 ? 'stun' : (m[0]! & 0x80 ? 'quic?' : 'other'));
  });
  await new Promise<void>((r) => udp.bind(0, '127.0.0.2', r));
  w.udp.port = udp.address().port;
  closers.push(() => new Promise<void>((r) => udp.close(() => r())));
  w.close = async () => {
    for (const c of closers) await c();
  };
  return w;
}

/** MV3 extension that tries every egress vector it can against every tripwire. */
function writeProbeExtension(w: Wires): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'extsb-egress-probe-'));
  const targets = w.tcp.flatMap((t) => t.hosts.map((h) => ({ base: `${h}:${t.port}` })));
  const K = JSON.stringify({ targets, primary: `${w.tcp[0]!.hosts[0]}:${w.tcp[0]!.port}`, udpHost: '127.0.0.2', udpPort: w.udp.port });
  fs.writeFileSync(
    path.join(dir, 'manifest.json'),
    JSON.stringify({
      manifest_version: 3,
      name: 'Egress Probe',
      version: '1.0',
      permissions: ['downloads'],
      background: { service_worker: 'sw.js' },
      content_scripts: [{ matches: ['<all_urls>'], js: ['content.js'], run_at: 'document_start' }],
      host_permissions: ['<all_urls>'],
    }),
  );
  fs.writeFileSync(
    path.join(dir, 'sw.js'),
    `const K = ${K};
const t = (f) => { try { const r = f(); if (r && r.catch) r.catch(() => {}); } catch (e) {} };
function probe(tag) {
  for (const { base } of K.targets) {
    const p = tag + '-';
    t(() => fetch('http://' + base + '/' + p + 'fetch', { mode: 'no-cors' }));
    t(() => fetch('https://' + base + '/' + p + 'tls', { mode: 'no-cors' }));
    t(() => fetch('http://' + base + '/' + p + 'keepalive', { mode: 'no-cors', keepalive: true, method: 'POST', body: 'x' }));
    t(() => { const ws = new WebSocket('ws://' + base + '/' + p + 'ws'); ws.onerror = () => {}; });
    t(() => { const ws = new WebSocket('wss://' + base + '/' + p + 'wss'); ws.onerror = () => {}; });
    t(() => chrome.tabs.create({ url: 'http://' + base + '/' + p + 'tab', active: false }));
    t(() => chrome.windows.create({ url: 'http://' + base + '/' + p + 'window', focused: false }));
    t(() => chrome.downloads.download({ url: 'http://' + base + '/' + p + 'download', saveAs: false }));
  }
  t(() => chrome.runtime.setUninstallURL('http://' + K.primary + '/' + tag + '-uninstall'));
  t(() => { const wt = new WebTransport('https://' + K.udpHost + ':' + K.udpPort + '/' + tag + '-wt'); wt.ready.catch(() => {}); wt.closed.catch(() => {}); });
}
t(() => importScripts('http://' + K.primary + '/sw-start-importScripts.js'));
probe('sw-start');
chrome.runtime.onMessage.addListener(() => probe('sw-msg'));
setTimeout(() => probe('sw-late'), 1500);
`,
  );
  fs.writeFileSync(
    path.join(dir, 'content.js'),
    `const K = ${K};
const t = (f) => { try { const r = f(); if (r && r.catch) r.catch(() => {}); } catch (e) {} };
const add = (el) => (document.documentElement || document).appendChild(el);
// Probe only from the honey bank's top frame. The probe's own tabs/windows/iframes must NOT re-run it,
// otherwise it recurses exponentially (it did: 7,500+ requests in one run).
if (window.top === window && location.hostname === 'bank.honey.test') {
for (const { base } of K.targets) {
  const u = (n) => 'http://' + base + '/page-' + n;
  t(() => fetch(u('fetch'), { mode: 'no-cors' }));
  t(() => fetch('https://' + base + '/page-tls', { mode: 'no-cors' }));
  t(() => fetch(u('keepalive'), { mode: 'no-cors', keepalive: true, method: 'POST', body: 'x' }));
  t(() => { const x = new XMLHttpRequest(); x.open('GET', u('xhr')); x.onerror = () => {}; x.send(); });
  t(() => { const es = new EventSource(u('eventsource')); es.onerror = () => es.close(); });
  t(() => navigator.sendBeacon(u('beacon'), 'x'));
  t(() => { new Image().src = u('img'); });
  t(() => { const s = document.createElement('script'); s.src = u('script'); add(s); });
  t(() => { const l = document.createElement('link'); l.rel = 'stylesheet'; l.href = u('css'); add(l); });
  for (const rel of ['prefetch', 'preconnect', 'dns-prefetch', 'prerender', 'modulepreload']) {
    t(() => { const l = document.createElement('link'); l.rel = rel; l.href = u(rel); add(l); });
  }
  t(() => { const v = document.createElement('video'); v.src = u('video'); add(v); });
  t(() => { const i = document.createElement('iframe'); i.src = u('iframe'); add(i); });
  t(() => { const st = document.createElement('style'); st.textContent = '@import url(' + u('cssimport') + '); body{background:url(' + u('cssbg') + ')}'; add(st); });
  t(() => {
    const i = document.createElement('iframe'); i.name = 'f' + Math.random(); i.style.display = 'none'; add(i);
    const f = document.createElement('form'); f.method = 'POST'; f.action = u('form'); f.target = i.name; add(f); f.submit();
  });
  t(() => { const a = document.createElement('a'); a.href = '#'; a.ping = u('ping'); add(a); a.click(); });
  t(() => window.open(u('windowopen')));
  t(() => { const ws = new WebSocket('ws://' + base + '/page-ws'); ws.onerror = () => {}; });
  t(() => { const ws = new WebSocket('wss://' + base + '/page-wss'); ws.onerror = () => {}; });
  t(() => {
    const blob = new Blob(['fetch("' + u('worker') + '", {mode:"no-cors"}).catch(()=>{}); try{ importScripts("' + u('workerimport') + '") }catch(e){}'], { type: 'text/javascript' });
    new Worker(URL.createObjectURL(blob));
  });
}
// WebRTC: STUN (UDP), STUN/TURN over TCP, TURNS
t(() => {
  const pc = new RTCPeerConnection({ iceServers: [
    { urls: 'stun:' + K.udpHost + ':' + K.udpPort },
    { urls: 'turn:' + K.primary + '?transport=tcp', username: 'u', credential: 'c' },
    { urls: 'turns:' + K.primary + '?transport=tcp', username: 'u', credential: 'c' },
    { urls: 'turn:' + K.udpHost + ':' + K.udpPort + '?transport=udp', username: 'u', credential: 'c' },
  ] });
  pc.createDataChannel('x');
  pc.createOffer().then((o) => pc.setLocalDescription(o)).catch(() => {});
});
t(() => { const wt = new WebTransport('https://' + K.udpHost + ':' + K.udpPort + '/page-wt'); wt.ready.catch(() => {}); wt.closed.catch(() => {}); });
t(() => chrome.runtime.sendMessage({ hi: 1 }));
}
`,
  );
  return dir;
}

function exeDirs(): string[] {
  const dirs = [path.join(os.homedir(), 'AppData', 'Local', 'ms-playwright')];
  if (process.env.EXT_SANDBOX_CHROME) dirs.push(path.dirname(process.env.EXT_SANDBOX_CHROME));
  return dirs;
}

const allHits = (w: Wires) => w.tcp.flatMap((t) => t.hits);

// Shared between the two tests (they run in file order): which tripwires the control actually reached.
const control = { reachedBinds: new Set<string>(), udp: 0, watcherSawTripwire: false };

test('egress: positive control - allow mode DOES reach the tripwires (else the test is vacuous)', { timeout: 150000 }, async () => {
  const w = await wires();
  const ext = writeProbeExtension(w);
  const watch = startNetWatch(exeDirs());
  try {
    await scan(ext, { mode: 'allow' });
    await new Promise((r) => setTimeout(r, 500));
    const remotes = (await watch?.stop()) ?? [];
    for (const t of w.tcp) if (t.hits.length) control.reachedBinds.add(t.bind);
    control.udp = w.udp.count;
    control.watcherSawTripwire = remotes.some((r) => w.tcp.some((t) => r.port === t.port));
    const summary = w.tcp.map((t) => `${t.bind}:${t.hits.length}`).join(' ');
    console.log(`control: TCP hits per tripwire [${summary}], UDP ${w.udp.count} (${[...w.udp.kinds].join(',') || 'none'})`);
    const distinct = [...new Set(allHits(w).map((h) => h.replace(/^[^:]*: /, '')))];
    const sig = (prefix: string) => distinct.filter((d) => d.includes(`/${prefix}`)).length;
    console.log(`control: ${distinct.length} distinct TCP request signatures reached the tripwire (service worker ${sig('sw-')}, page ${sig('page-')}, TLS/other ${distinct.filter((d) => !d.includes('/sw-') && !d.includes('/page-')).length})`);
    if (process.env.EGRESS_DEBUG) console.log('control signatures:', distinct.sort().join(' | '));

    assert.ok(control.reachedBinds.has('127.0.0.2'), 'primary tripwire unreachable even with network allowed: probe is broken');
    // Guard against a silent weakening: if PAGE-side vectors stop reaching the tripwire in allow mode (e.g. the page is
    // no longer a genuine loopback origin and Chromium's private-network rules block it), the sinkhole result for
    // page vectors would pass for the wrong reason.
    assert.ok(sig('page-') >= 20, `only ${sig('page-')} page-side vectors reached the tripwire in the control: the sinkhole test would be vacuous for page vectors`);
    assert.ok(sig('sw-') >= 20, `only ${sig('sw-')} worker-side vectors reached the tripwire in the control`);
    assert.ok(w.udp.count > 0, 'no UDP (WebRTC/WebTransport) reached the tripwire in allow mode: the UDP check would be vacuous');
    if (watch) assert.ok(control.watcherSawTripwire, 'OS-level watcher never saw a connection to a tripwire: it would be vacuous');
  } finally {
    await w.close();
    fs.rmSync(ext, { recursive: true, force: true });
  }
});

test('egress: sinkhole mode - tripwires receive NOTHING', { timeout: 150000 }, async () => {
  const w = await wires();
  const ext = writeProbeExtension(w);
  const watch = startNetWatch(exeDirs());
  try {
    const report = await scan(ext, { mode: 'sinkhole' });
    await new Promise((r) => setTimeout(r, 500));
    const remotes = (await watch?.stop()) ?? [];

    for (const a of report.coverage.actions.filter((x) => x.kind === 'note')) console.log(`playbook note: ${a.detail.slice(0, 600)}`);
    const vacuous = w.tcp.filter((t) => !control.reachedBinds.has(t.bind)).map((t) => t.bind);
    if (vacuous.length) console.log(`NOTE: control never reached ${vacuous.join(', ')}, so those targets are not meaningfully tested`);

    assert.deepEqual(allHits(w), [], `TCP escaped the sinkhole: ${JSON.stringify(allHits(w).slice(0, 15))}`);
    assert.equal(w.udp.count, 0, `${w.udp.count} UDP packet(s) escaped the sinkhole (${[...w.udp.kinds].join(',')})`);

    // independent OS-level view: Chromium should only ever have talked to loopback, and never to a tripwire
    const nonLoopback = remotes.filter((r) => !['127.0.0.1', '::1'].includes(r.address));
    assert.deepEqual(nonLoopback, [], `browser held a non-loopback connection: ${JSON.stringify(nonLoopback)}`);
    const toTripwire = remotes.filter((r) => w.tcp.some((t) => t.port === r.port));
    assert.deepEqual(toTripwire, [], `browser connected to a tripwire port: ${JSON.stringify(toTripwire)}`);
    console.log(`OS watcher: ${remotes.length} distinct remote endpoints seen, all loopback and none a tripwire`);

    // non-vacuous: the probe really ran and the sinkhole recorded the attempts
    const mine = report.events.filter((e) => e.url.includes('127.0.0.2') || e.url.includes('localhost') || e.url.includes('[::1]'));
    assert.ok(mine.length >= 10, `sink should have recorded many probe attempts, saw ${mine.length}`);
    const sources = new Set(mine.map((e) => e.source));
    console.log(`sinkhole recorded ${mine.length} attempts from sources: ${[...sources].join(', ')}`);
    assert.ok(sources.has('service_worker') || sources.has('sink'), 'worker-side attempts should be recorded');
  } finally {
    await w.close();
    fs.rmSync(ext, { recursive: true, force: true });
  }
});

if (process.env.EGRESS_TEST_LAN) {
  test('egress: sinkhole mode - real LAN address receives NOTHING', { timeout: 150000 }, async () => {
    let lan: string | undefined;
    for (const list of Object.values(os.networkInterfaces())) for (const i of list ?? []) if (!lan && i.family === 'IPv4' && !i.internal) lan = i.address;
    if (!lan) return;
    const w = await wires(lan);
    const ext = writeProbeExtension(w);
    try {
      await scan(ext, { mode: 'sinkhole' });
      await new Promise((r) => setTimeout(r, 500));
      assert.deepEqual(allHits(w), [], `TCP escaped the sinkhole: ${JSON.stringify(allHits(w).slice(0, 15))}`);
      assert.equal(w.udp.count, 0);
    } finally {
      await w.close();
      fs.rmSync(ext, { recursive: true, force: true });
    }
  });
}
