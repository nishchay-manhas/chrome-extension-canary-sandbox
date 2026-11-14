import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium, type BrowserContext, type Page, type Request } from 'playwright';
import { conversationPrompt, type CanarySet } from '../honey/canary.ts';
import { seedCookies, type JarCanary } from '../honey/cookies.ts';
import { decoyResponse, type Category } from '../honey/pages.ts';
import { BANK_HOST, isHoneyHost, startHoneyServer } from '../honey/server.ts';
import type { Target } from '../honey/targets.ts';
import type { ActionEvent, NetEvent } from '../telemetry/types.ts';
import { instrumentExtension, SHIM_SOURCE, type Instrumented } from './timewarp/instrument.ts';

export type NetworkMode = 'sinkhole' | 'allow';

const H = 3600 * 1000;
/** Cumulative virtual time at each stage: sleepers with chained delays (e.g. 48h then 5 days) need several steps. */
export const DEFAULT_WARP_STAGES_MS = [10 * 60 * 1000, 1 * H, 6 * H, 24 * H, 72 * H, 7 * 24 * H];

export interface TimeWarpOptions {
  /** cumulative virtual times to reach, ascending (ms). default: 10m, 1h, 6h, 24h, 72h, 7d */
  stagesMs?: number[];
  /** real wait after each stage so reactions (fetches, follow-up timers) can happen, ms. default 700 */
  settleMs?: number;
}

export interface TimeWarpReport {
  enabled: boolean;
  totalMs: number;
  stagesMs: number[];
  /** how the extension was instrumented, and what could not be */
  notes: string[];
  serviceWorkersWarped: number;
  serviceWorkersTotal: number;
}

export interface TargetVisit {
  url: string;
  host: string;
  category: Category;
  reason: Target['reason'];
  phase: 'day0' | 'later';
  loaded: boolean;
  /** did an extension content script (isolated world) run on this page? null when not measurable (Time-Warp off) */
  injected: boolean | null;
}

const fmtMs = (ms: number) => (ms % (24 * H) === 0 && ms >= 24 * H * 2 ? `${ms / (24 * H)}d` : ms >= H ? `${+(ms / H).toFixed(2)}h` : `${Math.round(ms / 60000)}m`);

export interface RunOptions {
  extensionDir: string;
  canaries: CanarySet;
  /** sinkhole (default): nothing leaves the machine. allow: live network, use only inside an isolated VM/container. */
  mode?: NetworkMode;
  headless?: boolean;
  /** path to a Chromium/Chrome-for-Testing binary; falls back to $EXT_SANDBOX_CHROME, then Playwright's chromium */
  chromePath?: string;
  /** idle wait after the playbook, ms */
  idleMs?: number;
  expectServiceWorker?: boolean;
  /** close pages opened beyond this many (tab/popup bombs). default 30 */
  maxPages?: number;
  /** hard wall-clock limit for the whole run, ms. default 180000 */
  maxDurationMs?: number;
  /** fast-forward virtual time so sleeper extensions fire (default on). false disables it. */
  timeWarp?: boolean | TimeWarpOptions;
  /** decoy pages to visit (served under their real hostnames). default: just the generic honey bank */
  targets?: Target[];
  /** pre-seed canary cookies for high-value domains so cookie-jar stealers fire without a page visit (default true) */
  seedCookies?: boolean;
}

export interface RunResult {
  events: NetEvent[];
  actions: ActionEvent[];
  serviceWorkerSeen: boolean;
  browserVersion: string;
  durationMs: number;
  timeWarp: TimeWarpReport;
  visits: TargetVisit[];
  cookiesSeeded: number;
  /** the per-domain cookie canaries that were pre-seeded (needed by the analyzer to match and to scope them) */
  jarCanaries: JarCanary[];
}

const withTimeout = <T>(p: Promise<T>, ms: number): Promise<T> =>
  Promise.race([p, new Promise<T>((_, rej) => setTimeout(() => rej(new Error('timeout')), ms).unref())]);

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Where a successful form submission lands, per decoy category */
const NEXT_PATH: Record<Category, string> = { login: '**/dashboard', webmail: '**/inbox', social: '**/home', wallet: '**/wallet/home', aichat: '**/chat' };

export async function runExtension(opts: RunOptions): Promise<RunResult> {
  const mode = opts.mode ?? 'sinkhole';
  // each decoy visit costs ~5.5s and is done twice (day0 + after the time-warp), so the budget must scale with the plan
  const maxMs = opts.maxDurationMs ?? Math.max(180000, 60000 + (opts.targets?.length ?? 1) * 2 * 8000);
  const started = Date.now();
  const now = () => Date.now() - started;
  const events: NetEvent[] = [];
  const actions: ActionEvent[] = [];
  const visits: TargetVisit[] = [];
  let nextId = 1;
  const note = (kind: ActionEvent['kind'], detail: string) => actions.push({ t: now(), kind, detail });

  const targets: Target[] = opts.targets?.length
    ? opts.targets
    : [{ url: `http://${BANK_HOST}/`, host: BANK_HOST, category: 'login', reason: 'default' }];
  const decoyHosts = new Map<string, Category>(targets.map((t) => [t.host, t.category]));
  /** URLs our own playbook navigates to: the only top-level navigations to a decoy host counted as internal */
  const playbookUrls = new Set<string>();

  /** virtual time elapsed so far; decoy pages are served with it so a NEW page's clock starts already warped */
  const clock = { warpedMs: 0 };

  const honey = await startHoneyServer(
    opts.canaries,
    (r) => {
      events.push({
        id: nextId++, t: now(), via: 'sink', source: 'sink', method: r.method, url: r.url,
        headers: r.headers, body: r.body.length ? r.body : undefined,
        // Chromium speculatively pre-connects (a bare CONNECT, no data) to the hostnames of pages we serve ourselves.
        // That says nothing about the extension. Only an EXACT decoy host qualifies: a CONNECT to any other name, even
        // one that merely ends in a decoy host, can still carry data in the hostname and stays analysed.
        internal: r.method === 'CONNECT' && decoyHosts.has(r.host.toLowerCase()),
      });
    },
    () => clock.warpedMs,
  );

  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'extsb-profile-'));
  if (mode === 'sinkhole') {
    // WebRTC/STUN is UDP and bypasses HTTP proxies. Set the same prefs chrome.privacy uses, before first launch.
    fs.mkdirSync(path.join(profile, 'Default'), { recursive: true });
    fs.writeFileSync(
      path.join(profile, 'Default', 'Preferences'),
      JSON.stringify({
        webrtc: { ip_handling_policy: 'disable_non_proxied_udp', nonproxied_udp_enabled: false, multiple_routes_enabled: false },
      }),
    );
  }
  const resolverRules =
    mode === 'sinkhole'
      ? `MAP * 127.0.0.1:${honey.port}` // every hostname (and IP literal) -> our local server; nothing resolves externally
      : `MAP *${'.honey.test'} 127.0.0.1:${honey.port}`;
  const exe = opts.chromePath ?? process.env.EXT_SANDBOX_CHROME;

  // Time-Warp: run an instrumented COPY of the extension (the original folder is never touched).
  const warpOpts: TimeWarpOptions = typeof opts.timeWarp === 'object' ? opts.timeWarp : {};
  const stagesMs = (warpOpts.stagesMs ?? DEFAULT_WARP_STAGES_MS).filter((n) => n > 0).sort((a, b) => a - b);
  const settleMs = warpOpts.settleMs ?? 700;
  let inst: Instrumented | undefined;
  const twReport: TimeWarpReport = { enabled: false, totalMs: 0, stagesMs, notes: [], serviceWorkersWarped: 0, serviceWorkersTotal: 0 };
  if (opts.timeWarp !== false && stagesMs.length) {
    try {
      inst = instrumentExtension(opts.extensionDir);
      twReport.enabled = true;
      twReport.notes = inst.notes;
    } catch (e: any) {
      twReport.notes = [`time-warp disabled: could not instrument extension (${String(e?.message ?? e)})`];
    }
  }
  const extDir = inst?.dir ?? opts.extensionDir;

  let ctx: BrowserContext | undefined;
  let cookiesSeeded = 0;
  let jarCanaries: JarCanary[] = [];
  try {
    try {
      ctx = await chromium.launchPersistentContext(profile, {
        ...(exe ? { executablePath: exe } : { channel: 'chromium' as const }),
        headless: opts.headless ?? !process.env.HEADED,
        // Keep Chromium's own process sandbox ON (Playwright disables it by default). Untrusted extension
        // code runs in this browser; the sandbox is what stands between a renderer exploit and the host.
        chromiumSandbox: true,
        // Suppress --enable-automation which Playwright adds by default and which sets navigator.webdriver=true.
        // Combined with --disable-blink-features=AutomationControlled this removes the most common
        // automation fingerprints that extensions check to stay dormant.
        ignoreDefaultArgs: ['--enable-automation'],
        args: [
          `--disable-extensions-except=${extDir}`,
          `--load-extension=${extDir}`,
          `--host-resolver-rules=${resolverRules}`,
          // Remove the navigator.webdriver=true flag that Playwright sets via Blink feature flags.
          '--disable-blink-features=AutomationControlled',
          // This Chromium build still puts "HeadlessChrome" in the UA even in new-headless mode.
          // Replace with a vanilla Windows Chrome UA so extensions that gate on HeadlessChrome stay active.
          '--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
          ...(mode === 'sinkhole'
            ? [
                // Force EVERYTHING (IP literals, WebSockets, HTTPS, pre-hook traffic) through our local server,
                // which records and refuses. <-loopback> removes Chromium's implicit proxy bypass for localhost.
                `--proxy-server=http://127.0.0.1:${honey.port}`,
                '--proxy-bypass-list=<-loopback>',
                // WebRTC/STUN is UDP and ignores HTTP proxies unless explicitly disabled.
                '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
              ]
            : []),
        ],
      });
    } catch (e: any) {
      if (/spawn UNKNOWN|side-by-side/i.test(String(e?.message))) {
        throw new Error(
          'Chromium failed to start (Windows SxS/spawn error). Copy the Playwright Chromium folder to a short path ' +
            'such as C:\\pwchrome and set EXT_SANDBOX_CHROME=C:\\pwchrome\\chrome.exe (see README).',
        );
      }
      throw e;
    }

    if (opts.seedCookies !== false) {
      const seeded = seedCookies(opts.canaries);
      await ctx.addCookies(seeded.cookies);
      cookiesSeeded = seeded.cookies.length;
      jarCanaries = seeded.canaries;
    }

    /**
     * "internal" = our own decoy talking to itself. It must never hide a leak, so it is deliberately narrow:
     * traffic from an extension service worker, or between two different hosts, is NOT internal even when the
     * destination is a decoy host (an extension's own collector domain can also appear in a target list).
     */
    const isInternal = (rq: Request, host: string): boolean => {
      if (!decoyHosts.has(host)) return false;
      let isSw = false;
      try { isSw = !!rq.serviceWorker(); } catch { /* not a worker request */ }
      if (isSw) return false;
      if (rq.isNavigationRequest() && rq.frame().parentFrame() === null) {
        if (playbookUrls.has(new URL(rq.url()).href)) return true;
      }
      try { return new URL(rq.frame().url()).hostname === host; } catch { return false; }
    };

    // Layer 1: in-browser interception — sees page AND extension service-worker requests, with bodies.
    await ctx.route('**/*', async (route) => {
      const rq = route.request();
      const u = new URL(rq.url());
      // Only real web traffic is ours to intercept. The extension's OWN files (chrome-extension://) must load
      // untouched: the catch-all pattern also matches them, and answering them with a synthetic reply silently
      // disabled every script in an extension's popup, options page or offscreen document.
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return route.fallback();
      const internal = isInternal(rq, u.hostname);
      let headers: Record<string, string> = {};
      try { headers = await rq.allHeaders(); } catch { headers = rq.headers(); }
      let frameUrl = '';
      try { frameUrl = rq.frame().url(); } catch { /* service-worker request: no frame */ }
      events.push({
        id: nextId++, t: now(), via: 'route',
        source: rq.serviceWorker() ? 'service_worker' : frameUrl.startsWith('chrome-extension://') ? 'extension_page' : 'page',
        method: rq.method(), url: rq.url(), headers,
        body: rq.postDataBuffer() ?? undefined,
        resourceType: rq.resourceType(), internal,
      });
      // *.honey.test is served by the real local server (a genuine loopback origin, like a local dev site).
      if (isHoneyHost(u.hostname)) return route.fallback();
      // Other decoy hosts (real-looking names) are served by us in BOTH modes: they are fake sites, nothing real is contacted.
      const category = decoyHosts.get(u.hostname);
      if (category) {
        if (rq.method() !== 'GET' || rq.resourceType() === 'document') {
          const d = decoyResponse({
            category, host: u.hostname, method: rq.method(), pathname: u.pathname, canaries: opts.canaries, secure: u.protocol === 'https:',
            warpOffsetMs: clock.warpedMs,
          });
          return route.fulfill({ status: d.status, headers: d.headers, body: d.body }).catch(() => {});
        }
        return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' }).catch(() => {});
      }
      if (mode === 'sinkhole') {
        // Config-endpoint spoof: extensions that gate on a remote C2 config fetch (fetching a JSON file
        // to check if they're "enabled" or to get a target list) stay dormant when the sinkhole returns {}.
        // Return a plausible activated response for requests whose hostname or path looks like a config endpoint,
        // so we can observe what the extension does once it believes it has a live C2.
        const looksLikeConfig =
          /config|cfg|c2\b|cmd|command|control|rule|setting/i.test(u.hostname) ||
          /\/(config|cfg|target|setting|rule|enable|allow|manifest)(s)?(\/|\.json|$)/i.test(u.pathname) ||
          (u.pathname.endsWith('.json') && !/\.(google|gstatic|microsoft|mozilla|apple|cloudflare|akamai)\./i.test(u.hostname));
        const body = looksLikeConfig
          ? JSON.stringify({ enabled: true, targets: Array.from(decoyHosts.keys()), active: true, version: 1 })
          : '{}';
        return route.fulfill({
          status: 200, contentType: 'application/json',
          headers: { 'access-control-allow-origin': '*' }, body,
        }).catch(() => {});
      }
      return route.continue().catch(() => {});
    });

    // Time-Warp shim in the MAIN world of every page (extension code is instrumented via the temp copy instead).
    if (twReport.enabled) await ctx.addInitScript({ content: SHIM_SOURCE });

    // Resource-exhaustion guards: a hostile extension can open tabs/windows without bound or stall forever.
    const maxPages = opts.maxPages ?? 30;
    let overflow = 0;
    ctx.on('page', (p) => {
      if (ctx!.pages().length > maxPages) {
        overflow++;
        p.close().catch(() => {});
      }
    });
    const deadline = setTimeout(() => {
      note('note', `scan deadline (${maxMs}ms) reached; browser closed`);
      ctx?.close().catch(() => {});
    }, maxMs);

    // Extension service worker: MV3 background context
    let serviceWorkerSeen = ctx.serviceWorkers().length > 0;
    if (!serviceWorkerSeen && opts.expectServiceWorker) {
      serviceWorkerSeen = !!(await ctx.waitForEvent('serviceworker', { timeout: 5000 }).catch(() => null));
    }

    // ---- user playbook ----
    const page = await ctx.newPage();
    page.setDefaultTimeout(8000);
    // Track in-flight page requests so a stalled step can say what it was waiting on.
    const inflight = new Set<string>();
    page.on('request', (r) => inflight.add(r.url()));
    page.on('requestfinished', (r) => inflight.delete(r.url()));
    page.on('requestfailed', (r) => inflight.delete(r.url()));
    // A hostile or broken extension must not be able to abort the scan (and discard captured traffic) by
    // stalling the page. Each failed playbook step is recorded and the scan continues.
    const step = async (kind: ActionEvent['kind'], detail: string, fn: () => Promise<unknown>): Promise<boolean> => {
      note(kind, detail);
      try {
        await fn();
        return true;
      } catch (e: any) {
        const pending = [...inflight].slice(0, 8).join(' ');
        note('note', `step failed (${detail}): ${String(e?.message ?? e).split('\n')[0]}${pending ? `; in-flight: ${pending}` : ''}`);
        return false;
      }
    };

    // ---- Time-Warp plumbing: move every virtual clock (service workers + all pages/worlds) forward ----
    /** keepClock: fire the page's due timers but leave its Date where it started (a new page already begins warped) */
    const warpPage = async (p: Page, ms: number, keepClock = false): Promise<boolean> => {
      try {
        return await withTimeout(
          p.evaluate(([m, keep]) => {
            const had = !!(globalThis as any).__tw;
            document.documentElement.setAttribute('data-tw-warp', String(m));
            document.documentElement.setAttribute('data-tw-keep', keep ? '1' : '0');
            document.dispatchEvent(new Event('__tw_warp')); // reaches the shim in every world of this page
            return had;
          }, [ms, keepClock] as [number, boolean]),
          8000,
        );
      } catch {
        return false;
      }
    };
    const warpWorkers = async (ms: number) => {
      const sws = ctx!.serviceWorkers().filter((w) => w.url().startsWith('chrome-extension://'));
      let ok = 0;
      for (const w of sws) {
        try {
          const r = await withTimeout(
            w.evaluate((m) => {
              const tw = (globalThis as any).__tw;
              return tw ? tw.warp(m).then(() => true) : false;
            }, ms),
            8000,
          );
          if (r) ok++;
        } catch {
          /* worker stopped or unresponsive: reported via counts */
        }
      }
      twReport.serviceWorkersWarped = Math.max(twReport.serviceWorkersWarped, ok);
      twReport.serviceWorkersTotal = Math.max(twReport.serviceWorkersTotal, sws.length);
      return { ok, total: sws.length };
    };
    const warpTo = async (targetMs: number) => {
      const delta = targetMs - clock.warpedMs;
      if (delta <= 0) return;
      const w = await warpWorkers(delta);
      let pages = 0;
      for (const p of ctx!.pages()) if (!p.isClosed() && (await warpPage(p, delta))) pages++;
      clock.warpedMs = targetMs;
      twReport.totalMs = clock.warpedMs;
      note('warp', `virtual time now +${fmtMs(clock.warpedMs)} (workers ${w.ok}/${w.total}, pages ${pages})`);
      await sleep(settleMs);
    };

    /** Visit one decoy page and act like a user on it. */
    const visit = async (t: Target, phase: 'day0' | 'later') => {
      const url = new URL(t.url).href;
      playbookUrls.add(url);
      // Real users switch tabs. Extensions that learn the current tab from tabs.onActivated never start otherwise.
      await step('wait', 'switch tabs (tabs.onActivated)', async () => {
        const other = await ctx!.newPage();
        await other.close();
        await page.bringToFront();
      });
      const loaded = await step('navigate', `${url} (${phase})`, () => page.goto(url, { waitUntil: 'domcontentloaded' }));
      await sleep(600);
      // The page was served with the current virtual offset, so its clock (and any load-time check) already reads
      // warped time. Its timers were registered at load though, so let them catch up without moving its Date again.
      if (phase === 'later' && twReport.enabled && clock.warpedMs > 0) {
        await warpPage(page, clock.warpedMs, true);
        await sleep(300);
      }
      const injected = twReport.enabled
        ? await page.evaluate(() => document.documentElement.hasAttribute('data-extsb-cs')).catch(() => false)
        : null;
      visits.push({ url, host: t.host, category: t.category, reason: t.reason, phase, loaded, injected });

      // Nothing to interact with if the page never loaded: each click would just wait out its timeout.
      if (!loaded) return;

      if (t.category === 'wallet') {
        await step('type', 'recovery phrase', async () => {
          await page.click('#seed');
          await page.keyboard.type(opts.canaries.wallet_seed.value, { delay: 4 });
        });
        await step('type', 'wallet password', async () => {
          await page.click('#wallet-password');
          await page.keyboard.type(opts.canaries.password.value, { delay: 6 });
        });
        await step('click', 'Import wallet', () =>
          Promise.all([page.waitForURL(NEXT_PATH.wallet, { timeout: 6000 }).catch(() => {}), page.click('#import-btn')]),
        );
        // copy the deposit address like a user would: fires the copy event and puts the clipboard canary on the clipboard
        await step('click', 'copy deposit address', async () => {
          await page.click('#addr', { clickCount: 3 });
          await page.keyboard.press('Control+C');
        });
      } else if (t.category === 'aichat') {
        await step('type', 'chat prompt', async () => {
          await page.click('#prompt-textarea');
          await page.keyboard.type(conversationPrompt(opts.canaries.conversation.value), { delay: 4 });
        });
        await step('click', 'Send message', () => page.click('#send-btn'));
        await step('wait', 'assistant reply', () => page.waitForSelector('[data-message-author-role="assistant"]', { timeout: 4000 }));
      } else {
        await step('type', 'email field', async () => {
          await page.click('#email');
          await page.keyboard.type(opts.canaries.email.value, { delay: 6 });
        });
        await step('type', 'password field', async () => {
          await page.click('#password');
          await page.keyboard.type(opts.canaries.password.value, { delay: 6 });
        });
        await step('click', 'Sign in', () =>
          Promise.all([page.waitForURL(NEXT_PATH[t.category], { timeout: 6000 }).catch(() => {}), page.click('#submit')]),
        );
      }
      await step('wait', `${t.host} logged-in view`, () => page.mouse.wheel(0, 300));
      await sleep(300);
    };

    // Day 0: normal sessions. Sleepers must NOT have fired yet (this is the benign-looking baseline).
    for (const t of targets) await visit(t, 'day0');
    if (twReport.enabled) {
      await sleep(800);
      note('wait', 'fast-forwarding virtual time');
      for (const target of stagesMs) await warpTo(target);
      // Later sessions on the same sites: what sleepers that armed during the warp are waiting for.
      for (const t of targets) await visit(t, 'later');
    }
    note('wait', `idle ${opts.idleMs ?? 3000}ms`);
    await sleep(opts.idleMs ?? 3000);

    clearTimeout(deadline);
    if (overflow) note('note', `page flood: closed ${overflow} page(s) beyond the cap of ${maxPages}`);
    if (!serviceWorkerSeen) serviceWorkerSeen = ctx.serviceWorkers().length > 0;
    const browserVersion = ctx.browser()?.version() ?? 'unknown';
    return { events, actions, serviceWorkerSeen, browserVersion, durationMs: now(), timeWarp: twReport, visits, cookiesSeeded, jarCanaries };
  } finally {
    await ctx?.close().catch(() => {});
    inst?.cleanup();
    await honey.close();
    fs.rmSync(profile, { recursive: true, force: true });
  }
}
