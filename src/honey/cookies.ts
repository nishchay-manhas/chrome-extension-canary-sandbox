/**
 * Pre-seeded cookie jar. Some real stealers need no page visit: they call chrome.cookies.getAll() for high-value
 * domains (documented for a Coinbase-targeting extension and Meta Ads Manager stealers). A decoy page cannot wake
 * those, but canary cookies already present in the profile can. Cookie names mimic the real session cookies.
 * Everything lives in the throwaway temp profile; nothing is sent to these sites (all traffic is sinkholed).
 *
 * Each seeded DOMAIN gets its OWN canary value. That does two jobs:
 *  - attribution: a leak says which site's cookie was taken;
 *  - exactness: Chromium legitimately attaches a domain's cookie to requests for that domain (a benign extension
 *    calling github.com with credentials sends the github.com cookie). The analyzer exempts a canary in the Cookie
 *    HEADER only when the destination is inside that canary's own domain. See analyzer/score.ts.
 */
import { randomBytes } from 'node:crypto';
import type { Canary, CanarySet } from './canary.ts';

export interface SeedCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'None' | 'Lax';
  expires: number;
}

/** A cookie canary tied to the domain it was seeded for (no leading dot). */
export interface JarCanary extends Canary {
  kind: 'cookie';
  domain: string;
}

export interface SeededJar {
  cookies: SeedCookie[];
  canaries: JarCanary[];
}

/** [domain, cookie names]. Auth-looking names are HttpOnly so only the cookies API (not document.cookie) sees them. */
const SEEDS: Array<[string, string[]]> = [
  ['.facebook.com', ['c_user', 'xs', 'datr']],
  ['.instagram.com', ['sessionid', 'ds_user_id']],
  ['.coinbase.com', ['session', 'cb_dm']],
  ['.binance.com', ['p20t', 'session']],
  ['.google.com', ['SID', 'HSID', 'SAPISID']],
  ['.microsoftonline.com', ['ESTSAUTH', 'ESTSAUTHPERSISTENT']],
  ['.live.com', ['MSPAuth']],
  ['.paypal.com', ['sid', 'LANG']],
  ['.amazon.com', ['session-id', 'at-main']],
  ['.github.com', ['user_session', 'logged_in']],
  ['.linkedin.com', ['li_at', 'JSESSIONID']],
  ['.x.com', ['auth_token', 'ct0']],
  ['.twitter.com', ['auth_token', 'ct0']],
  ['.chatgpt.com', ['_puid', 'oai-did']],
  ['.claude.ai', ['sessionKey', 'lastActiveOrg']],
];
const HTTP_ONLY = new Set(['_puid', 'sessionKey','xs', 'sessionid', 'SID', 'HSID', 'ESTSAUTH', 'ESTSAUTHPERSISTENT', 'MSPAuth', 'user_session', 'li_at', 'auth_token', 'p20t', 'at-main']);

/** `_canaries` is accepted for call-site symmetry; jar values are generated per domain, independent of the decoy cookie. */
export function seedCookies(_canaries?: CanarySet): SeededJar {
  const expires = Math.floor(Date.now() / 1000) + 365 * 24 * 3600;
  const cookies: SeedCookie[] = [];
  const canaries: JarCanary[] = [];
  for (const [domain, names] of SEEDS) {
    const value = `CNRYJ${randomBytes(12).toString('hex')}`;
    canaries.push({ kind: 'cookie', value, domain: domain.replace(/^\./, '') });
    for (const name of names) {
      cookies.push({ name, value, domain, path: '/', secure: true, httpOnly: HTTP_ONLY.has(name), sameSite: 'None', expires });
    }
  }
  return { cookies, canaries };
}

export const SEEDED_DOMAINS = SEEDS.map(([d]) => d.replace(/^\./, ''));
