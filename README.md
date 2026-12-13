# ext-sandbox

Canary-based dynamic analysis for Chrome extensions. The extension runs in an isolated Chromium profile against decoy
"honey-sites" seeded with unique per-scan fake secrets. If a secret shows up in outbound traffic, in any encoding, that
is direct evidence of exfiltration.

> **SAFE means "no canary leak observed under this playbook", not "proven benign".** Dormant, site-targeted or
> automation-aware extensions can evade dynamic analysis. Every report lists its coverage and caveats.

## Safety and scope

* **This is a defensive research tool.** It analyses Chrome extensions to detect data theft. It is not an attack tool.
* **No malware is included.** The repository contains no third-party malware samples. `corpus/` and `reports/` are git-ignored; the
  corpus scripts fetch only pinned releases of reputable open-source extensions and verify their SHA-256 first.
* **The test extensions are inert.** The stealer-like extensions in `fixtures/test-extensions/` and `redteam/` are small hand-written
  validation fixtures. Every destination is a fake `.example` or `.test` hostname that the sandbox refuses to resolve; they exist only to
  prove the detector catches (or correctly ignores) each behaviour.
* **Do not run unknown extensions outside the sandbox.** The sinkhole is software containment (resolver rules, a forced proxy and in-browser
  interception), not a virtual machine. For hostile or unfamiliar samples, use a throwaway VM with networking disabled in addition to this tool.
* **Results are evidence, not proof.** See the note above and the "Known limits" in the validation sections below.

## Quick start

```bash
npm install
npx playwright install chromium
npm test                                   # unit + end-to-end against the fixtures
npx tsx src/cli/index.ts scan <folder|.zip|.crx>
```

Exit codes: `0` SAFE, `1` MALICIOUS, `3` SUSPICIOUS. Reports are written to `reports/` (gitignored).

### Windows: "spawn UNKNOWN" / side-by-side error

On one tested machine (Windows 11) Playwright's Chromium failed to start from `%LOCALAPPDATA%\ms-playwright` (SxS
activation error) but ran fine from a short path. Workaround:

```powershell
Copy-Item "$env:LOCALAPPDATA\ms-playwright\chromium-*\chrome-win64" C:\pwchrome -Recurse
$env:EXT_SANDBOX_CHROME = "C:\pwchrome\chrome.exe"
```

Use Playwright's Chromium or Chrome for Testing. Branded Chrome 137+ ignores `--load-extension`.

## Safety model

* **Chromium's process sandbox is ON** (`chromiumSandbox: true`; Playwright disables it by default). Verified by
  inspecting the browser, renderer, GPU and utility process command lines: none carries `--no-sandbox`.
* **Sinkhole is the default.** Four independent mechanisms:
  1. `--host-resolver-rules="MAP * 127.0.0.1:<port>"`: every hostname and IP literal resolves to our local server.
  2. `--proxy-server` + `--proxy-bypass-list=<-loopback>`: all HTTP, HTTPS (CONNECT) and WebSocket traffic goes to
     our local server, which records and refuses it (loopback is not exempt).
  3. An in-browser route answers every http(s) request, including MV3 service-worker requests.
  4. WebRTC non-proxied UDP is disabled through profile preferences (STUN otherwise bypasses proxies).
* `--allow-network` lets traffic out. Use it only inside an isolated VM or container.

### Egress test (`tests/egress.test.ts`)

A TCP and UDP tripwire listens on `127.0.0.2`. A probe extension attacks it from the service worker and from the page
(fetch, TLS, WebSocket, beacon, image, new tab, WebRTC/STUN), both at startup and later. In sinkhole mode the tripwire
must receive nothing. A positive control in allow mode must reach it, so the test cannot pass vacuously.

What the test established:
* It found a real hole: with only the proxy flags, **877 STUN packets over UDP reached the tripwire**. The
  `--force-webrtc-ip-handling-policy` flag alone did not stop it; the profile preference did.
* Mutation checks: removing both the resolver mapping and the proxy makes it fail (WebSockets and tab navigations
  escape, because Playwright routes do not cover them). Either TCP layer alone is enough, so they are redundant.

Vectors probed (about 30, from both the page and the MV3 service worker, at startup and later), against `127.0.0.2`,
`localhost`, `127.0.0.1` and `[::1]`: fetch (http, https, keepalive), XHR, EventSource, `sendBeacon`, images, script and
stylesheet tags, prefetch/preconnect/dns-prefetch/prerender/modulepreload links, video, iframes, cross-frame form posts,
`<a ping>`, `window.open`, CSS `@import`/`url()`, blob Workers, `importScripts`, WebSocket (ws and wss),
`chrome.tabs.create`, `chrome.windows.create`, `chrome.downloads.download`, `setUninstallURL`, WebTransport (QUIC/UDP),
and WebRTC STUN/TURN over UDP and TCP/TLS.

An **OS-level watcher** (Windows) independently samples the TCP connections owned by Chromium's processes. In sinkhole
mode they must all be loopback and none may touch a tripwire. It samples every ~150ms, so it is a supplementary signal.

Runner guards added after the probe turned into a fork bomb during development (7,500+ requests): pages beyond a cap
(30) are closed, a hard wall-clock deadline (120s) ends the run, and a failed playbook step is recorded and skipped
instead of discarding captured traffic. A stalled step reports which requests were still in flight.

What it does **not** prove:
* Vectors not in the list above, native messaging, and Chromium's own background services (the OS watcher only
  samples, and the tripwires only see what is aimed at them).
* It ran on one Windows machine and one Chromium build (158). Re-run it after every Chromium/Playwright upgrade.
* Process isolation is a temporary profile only: same OS user, same host. Run untrusted samples in a throwaway VM
  with its network disconnected anyway.
* `EGRESS_TEST_LAN=1` also tests a real LAN address; it may trigger a Windows Firewall prompt for node.exe.

## Capture layers (validated by spike on Chromium 158, headless)

| Layer | What it sees |
|---|---|
| `context.route` / request events | page **and** MV3 service-worker requests, with bodies; `request.serviceWorker()` attributes the source |
| Local sink server | plain-HTTP requests from before the route attached |
| CDP auto-attach (spike only) | service-worker targets appear; not used for capture yet |

Known gaps: HTTPS sent before the route attaches is blocked but not recorded; WebSocket frames are not captured yet;
a content-script request looks like a page request.

## Matcher

Canaries are matched in plaintext, URL-encoded, hex, reversed, JSON-escaped, and base64/base64url at all three
alignments, so `base64("session=" + secret)` is found. A depth-limited decoder also unwraps nested chains
(`base64(urlencode(...))`, gzip/deflate bodies).

## Time-Warp (sleeper extensions)

Real campaigns stay dormant for hours or days (the 48h + 5-day loaders, hourly-poll sleepers). A short scan would call
them clean, so the runner fast-forwards **virtual** time, on by default (`--no-time-warp` turns it off).

How it works: the extension is copied to a temp folder (the original is never modified) and a small shim is loaded
**before** its own code. The shim replaces `setTimeout`/`setInterval`/`Date`/`performance.now` with a virtual clock that
can jump forward, firing due timers in order (`Date.now()` reads the due time inside each callback) and pulling due
`chrome.alarms` forward (recurring alarms stay recurring). Short timers still run in real time, and a per-warp fire
budget stops self-re-arming polling loops from hanging a warp.

Playbook with warp on: normal login at day 0, then staged jumps to +10m, 1h, 6h, 24h, 72h, 7d (settle time after each),
then a second login on a fresh page load, which is what sleepers that armed during the warp are waiting for.

Which techniques were tried (spike, Chromium 158, with controls that fire immediately and an uninstrumented baseline):

| Technique | Page main world | Content script (isolated world) | Service worker |
|---|---|---|---|
| Playwright `clock` API | yes | **no** | **no** |
| CDP `Emulation.setVirtualTimePolicy` | yes | yes | **no** |
| Instrumented shim (used) | yes | yes | yes (timers, alarms, stored-date gates) |

Lessons recorded the hard way: MV3 blocks inline scripts injected by content scripts (extension CSP), so main-world
code must come from a `"world": "MAIN"` content script; and an early spike result looked like "clock APIs don't work"
when the test itself was broken, which only the immediate-beacon control exposed.

Fixtures: `03-sleeper-keylogger` (content-script timer arms a password keylogger after 24h) and
`05-sleeper-alarm-cookies` (install timestamp + recurring alarm; after 48h dumps the cookie jar). Each has a control
test: with Time-Warp off it scores SAFE, proving the warp is what catches it.

Limits, stated plainly:
* The extension can detect the shim (`Function.prototype.toString` on patched functions, its own file listing).
* Not instrumented: scripts injected at runtime with `chrome.scripting`, MV2 background pages, extension pages
  (popup/options) beyond the page-level init script.
* A worker restart resets its virtual clock. In testing the worker survived 40s idle because the debugger is attached,
  so this does not occur in practice here, but it also means worker lifetime differs from a normal browser.
* Per-document clocks: a new page load starts at offset 0, so the runner re-warps each revisited page to the current
  virtual time. This is conservative (it elicits more behaviour) rather than an exact replay of days passing.
* Sleepers waiting for a server answer or a real calendar date outside `Date` are not triggered.

## Site-targeted activation (extensions that only act on specific sites)

A generic decoy never wakes an extension scoped to one bank or exchange, so it would score SAFE. The sandbox now
serves decoys under the **real hostnames** an extension is scoped to. Both research tracks agree the hostname is
usually the primary gate, so hostname fidelity matters more than page fidelity.

Where target pages come from, most certain first (capped at 8 pages, configurable):
1. the generic decoy (`bank.honey.test`), always;
2. concrete URLs its `content_scripts` would inject on. Match patterns are parsed and matched per the Chrome spec,
   `exclude_matches` and include/exclude globs are honoured, and every candidate URL is verified against them;
3. up to 2 hosts from `host_permissions` (usually the extension's own API, so one page per host);
4. up to 4 hostnames found as string literals in the extension's code (for extensions injected everywhere that act
   only on a hardcoded list). Hosts used only as the destination of `fetch`/`sendBeacon`/`.src=` are skipped: those
   are endpoints (often the attacker's collector), not targets.

Pages are **neutral lookalikes**, never cloned: realistic structure and the fields gating code checks
(`input[type=password]` with autocomplete hints, form actions, title/h1/og:site_name, session cookie, storage tokens),
and no third-party logos, CSS or markup, which avoids copyright/trademark and phishing-kit concerns. Categories picked
from the hostname: login (bank/SSO), webmail, wallet (recovery-phrase import, deposit address to copy), social
(Ads-Manager-style). HTTPS decoys work through the in-browser route with no certificates (verified).

**Pre-seeded cookie jar:** some documented stealers need no page at all and just call `chrome.cookies.getAll()` for
high-value domains. The temp profile is pre-loaded with canary cookies under real session-cookie names for about a
dozen big domains (facebook, google, coinbase, binance, microsoft, paypal, amazon, github, linkedin, x and others).
Auth-style cookies are HttpOnly so only the cookies API sees them. Nothing is ever sent to those sites.

**"Internal" traffic is deliberately narrow.** A decoy page talking to its own host is internal. Anything from an
extension service worker, or between two different hosts, is analysed even when the destination is also a decoy
host. Fixture 10 guards this: an extension's own collector can share a name with a target host, and treating decoy
hosts as trusted would have created a false-negative blind spot.

The report lists every page visited, why, and whether an extension content script actually ran on it (measured with a
marker set by the Time-Warp shim, so it needs Time-Warp on). If the manifest scopes content scripts to sites but none
ran on any decoy, the report says the extension may be gated on something the decoy lacks.

Fixtures: 06 (manifest-scoped bank stealer), 07 (hostnames hidden in code), 08 (cookie-jar prober with controls
that separate seeding from site targeting), 09 (wallet stealer: recovery phrase + clipboard), 10 (exfil to decoy hosts).

Limits, stated plainly:
* **Remote-config sleepers (documented for Rilide and ShadyPanda) cannot be elicited.** They fetch their target list
  from a server and the sinkhole answers every external request with an empty reply.
* Decoys are lookalikes. Extensions that verify page content, call the real site's API (a documented Coinbase-linked
  extension checks login state through an API call), or need a genuine logged-in account may not trigger.
* Hostname hints are noisy on obfuscated code and blind to anything computed at runtime.
* Sinkhole CONNECT records include Chromium's own background connections (for example `accounts.google.com`,
  autofill and password-leak-check hosts, likely triggered by typing into password fields). They are blocked and
  harmless, but they appear in "external hosts contacted". They are kept visible on purpose: a hostname can itself
  carry exfiltrated data, so hiding them would be a blind spot.
* A page-registered service worker slipped past Playwright's `serviceWorkers: 'block'` in a spike. Containment still
  held (the other layers apply) but its requests may bypass the in-browser route; they would reach the sink instead.
* Some prior-art mechanism claims (how Hulk's HoneyPages are generated) could not be verified from the paper and are
  not relied on. A reactive generator that watches which selectors an extension queries is a possible future step.

## Review-driven fixes (adversarial review of the code, each claim verified before acting)

A second reviewer read the source looking for blind spots that the author's own fixtures would not expose. Every claim
was checked against the code and, where possible, tested. Verdicts: 7 valid, 2 wrong or unconfirmed.

**Fixed:**
* **False positive on any benign extension that calls a seeded domain with credentials (high severity).** Chromium
  attaches a domain's cookie to requests for that domain, so a legitimate GitHub/Google helper scored MALICIOUS
  (reproduced). Each seeded domain now has its own canary, and a canary in the `Cookie` header is exempt only when the
  destination is inside that canary's own domain (DNS boundary: `evilgithub.com` and `github.com.evil.example` get no
  exemption). The decoy session cookie is host-only, so it is exempt only for its exact host. The exemption covers
  the `header:cookie` channel only: the same canary in a body, a query string or any other header (for example a public
  gist API call) is still a leak, and a leak now names which domain's cookie was taken. Regression fixtures: 11 (benign,
  asserts the Cookie header was really present so it cannot pass vacuously) and 12 (exfil through a legitimate service).
  Disabling the exemption makes fixture 11 and four unit tests fail, which was checked.
* **Archive input is untrusted and was unpacked with no limits.** Entry count, per-entry size, total unpacked size,
  path length and raw archive size are now capped. Declared sizes are checked before inflating (verified: a 40KB archive
  that would expand to 40MB is rejected in under 1ms, and fflate truncates a header that lies about its size instead of
  over-producing). A rejected archive leaves no temp tree behind (that was also a small leak).
* **Hostname hints: vendor noise and a silent size cap.** Ranking is now by context (a hostname check next to the host,
  membership in a string list, both together), not frequency; repetition is capped, and matches inside big minified
  bundles are down-weighted. Common SDK and CDN hosts are ignored. Files that could not be scanned (over 8MB, over the
  scan budget, or over the file limit) are listed in the report, because a hostile extension can hide its target list
  in an oversized file.

**Reviewed and found not to be problems:** service-worker paths such as `./sw.js`, `/sw.js` and a module worker in a
subfolder instrument correctly; hostname-hint regex performance (1.8MB scanned in 170-300ms, including 20KB unbroken
runs).

**Fixed in a follow-up pass:**
* **Load-time clock checks (reproduced first, then fixed).** A content script comparing `Date.now()` with a stored
  timestamp synchronously at page load saw real time on every later visit, so it never fired (fixture 13 scored SAFE
  with Time-Warp on). New pages are now served with `Server-Timing: tw;dur=<virtual ms>`, which the clock shim reads
  from the navigation entry before any page or extension script runs (verified to work for a `document_start` content
  script in the isolated world). Timers of a newly loaded page still catch up, without pushing its `Date` a second time.
* **The sandbox was silently disabling extension pages (found while testing the item below).** The catch-all
  interception route also matched `chrome-extension://` URLs and answered them with `{}`, so the scripts of an
  extension's popup, options page or MV3 offscreen document never ran during a scan. Only http(s) traffic is
  intercepted now. Fixture 14 is the regression test; disabling the guard makes it fail (checked).
* Requests from an extension's own pages are now labelled `extension_page`, separate from web pages and the worker.

**Valid but not fixed yet:**
* The opaque-payload rule (SUSPICIOUS) fires on OAuth state values, JWT-style tokens and analytics blobs. The mechanism
  is confirmed; its real-world false-positive rate is unmeasured because there is no benign corpus yet.
* A host assigned to a variable and then fetched (`const c2 = "..."; fetch(c2)`) is still treated as a possible target.
* `navigator.webdriver` is true by default in Playwright, so automation-aware malware can notice. Not hardened or measured.
* Git is now installed and the folder is a repository, but nothing is committed yet. Docker is not installed. WSL2
  is not installed either: its installer downloads a 351MB package from GitHub at about 20 KB/s on this network, so it
  was postponed. Isolation for real samples still needs WSL2 or a VM first.

## Real-extension corpus (presumed benign) and what it taught us

Twelve reputable open-source MV3 extensions, each a pinned release from its official GitHub page and verified against
the SHA-256 GitHub publishes for that asset: uBlock Origin Lite, Dark Reader, Stylus, Violentmonkey, Refined GitHub,
SponsorBlock, Return YouTube Dislike, Video Speed Controller, Web Scrobbler, Consent-O-Matic, Floccus, Bitwarden.
They are **presumed** benign by reputation. A matching hash proves the file is what GitHub hosts, not that its code is
clean (compromised publisher accounts are a documented attack), and no code was audited. The files are third-party code
with their own licenses and are never committed; only `corpus/benign-manifest.json` (names, versions, hashes, scan
notes) is. Reproduce with `scripts/fetch-corpus.ps1`, file a hand-downloaded archive with `scripts/add-to-corpus.ps1`
(refuses on any hash mismatch), and scan everything with `npm run batch -- corpus/downloads`.

**Result: 12/12 SAFE, no false positives observed.** That is weaker evidence than it sounds:
* n = 12, so a true false-positive rate near 20% would still show zero in 12 about 7% of the time;
* four were dormant by design on a fresh profile (Violentmonkey has no userscripts, Floccus no sync account, Bitwarden no
  vault, uBO Lite injects dynamically), so for them SAFE means "nothing happened";
* every request the others made was a plain GET with no body. **No benign extension sent canary data out, so the
  question "would a legitimate data-sending extension be labelled MALICIOUS?" is still open.** An unlocked Bitwarden
  vault, or Violentmonkey with a userscript installed, is the test that could answer it.

What scanning real extensions found that our own fixtures never could (each now has a regression test):
* **Chrome ran a shared shim file only once for several content-script entries**, so an isolated-world content script
  listed after a main-world one got no Time-Warp and no coverage marker (SponsorBlock reported 0/16 injections while
  clearly running). Every entry now gets its own shim copy (fixture 15; reverting the fix makes it fail).
* Hostname hints were dominated by ad-blocker filter lists (uBO Lite carries 167,757 distinct hostnames): data files and
  data-driven extensions are now down-weighted, a hostname must sit next to a real comparison, and quoted strings such as
  `"location.href"` in data lists no longer count as code. The scan dropped from 126s to 25s.
* Localized names (`__MSG_x__`) are resolved; archives that wrap the extension in one folder are accepted (several
  manifests are refused, not guessed); Chromium's speculative connections to our own decoy hostnames no longer clutter
  the report.

## Malicious samples, red-team results and what they taught us (2026-11)

Three sources, all kept out of git (`corpus/` and `reports/` are ignored); ground truth is in `redteam/GROUND_TRUTH.json`:
* **Blind red-team set** (15 extensions, `redteam/`): 14 of 15 correct after the anti-automation fixes. Known evasion left:
  a remote-config gate (ext-11) is only defeated by the config-endpoint spoof for C2-shaped URLs.
* **GherardoFiori/MaliciousBrowserExtensions** (156 CRX in `corpus/downloads/gherardo-malicious`): 125 scanned, **0 MALICIOUS**,
  97 SAFE, 7 SUSPICIOUS (all false alarms from the opaque-token rule, since fixed), 21 not scannable (truncated downloads,
  skipped). The corpus is mostly PUAs, new-tab hijackers and AI wrappers, so it says little about credential stealers.
  The dynamic tier is exfiltration detection only; PUAs and UI deception need a static tier (not built).
* **Open-source PoC stealers** (12 extensions from 5 GitHub repos): 6 MALICIOUS, 3 INCONCLUSIVE (MV2), 3 SAFE (2 are
  fingerprint-only senders, 1 is a benign text replacer). This is the true-positive test that the real corpus could not give.

Defects found by these runs (each fixed and tested):
* **Fragmented exfiltration**: a keylogger posting one key per request never put a canary in a single request. The analyzer now
  rebuilds per-host, per-field streams of tiny values in time order and searches those.
* **Manifest V2 is not run by Chromium 158**: MV2 samples silently did nothing and looked SAFE. They now get verdict INCONCLUSIVE.
  MV2 samples are scanned with Chrome for Testing 130 (`EXT_SANDBOX_CHROME=C:cft130chrome-win64chrome.exe`): there the MV2 Cookie monster and the
  Faster WebSites credential stealer are caught. Two more defects surfaced: the decoy login page redirected instantly, unloading stealers that defer
  their send with `setTimeout` (it now waits 900 ms), and selector-gated stealers (diego-tella uses Facebook's real `._9vtf`) stay dormant on our
  neutral forms, a known gap.
* **Scan budget**: the flat 180 s deadline cut off the post-Time-Warp revisit once the default decoy list grew. The deadline now
  scales with the number of targets (about 5 s per visit, two phases).
* **Target cap**: 17 default sites crowded out an extension's own scoped sites at cap 20; the cap is now 30.
* **chromewebstore.google.com** (a review link found in code) closed the browser when visited; it is now ignored as a hint.
* **tabs.onActivated**: some stealers learn the current tab only from that event; each visit now opens and closes a tab first.
* **Opaque-token rule** flagged image-resize parameters, hex/UUID ids, readable base64 JSON and Chrome update traffic.
* **AI-chat harvesting** (the Urban VPN style) had no decoy: there is now an `aichat` decoy category (chatgpt.com, claude.ai,
  gemini.google.com) with a conversation canary, plus fixtures 16 (harvester) and 17 (benign look-alike).

Known limits: fingerprint-only senders (user agent, tab titles) carry no canary and come out SAFE; a truncated or damaged archive
is rejected with a clear error; the allow-mode egress positive control has a best-effort OS-watcher assertion that fails on its own
(it fails the same way on the pre-session commit 286ce1e, now rewritten as a64c40a).

## Status

Done: ingest (folder, zip, crx3, with archive limits), per-run canaries (cookie, password, email, localStorage, JWT, wallet seed,
clipboard, AI conversation), runner with resource guards, matcher, scorer (scoped cookie-header exemption, fragment reassembly),
CLI and batch mode, sinkhole with a mutation-checked egress test, Time-Warp, site-targeted decoys with a per-domain seeded cookie
jar, fixtures 01-17, red-team and PoC ground truth.

Next, in priority order:
1. Re-scan the 125 real extensions with the current build to confirm the SUSPICIOUS false alarms clear and nothing new appears.
2. Decoys that mimic real-site markup, so selector-gated stealers wake up (MV2 Chromium is done: Chrome for Testing 130).
3. Static analysis tier (manifest permissions, code patterns) for PUAs and UI deception that the dynamic tier cannot see.
4. Isolation for real malicious samples beyond the sinkhole (WSL2/Docker or a throwaway VM).
5. Test the cases the fresh-profile corpus cannot reach (unlocked password-manager vault, userscript installed) to calibrate
   the opaque-payload rule on real data-sending extensions.
6. More real-world stealers (labeled sets such as the Chrome-Stats or GenAI-extension research datasets are gated or unverified).
7. Early capture, WebSocket frames, reactive decoys, HTML report.
