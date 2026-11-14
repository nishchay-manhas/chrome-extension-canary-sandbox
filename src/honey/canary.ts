import { randomBytes } from 'node:crypto';

export type CanaryKind =
  | 'cookie'
  | 'password'
  | 'email'
  | 'localstorage'
  | 'jwt'
  | 'wallet_seed'
  | 'clipboard'
  | 'conversation';

/** What the playbook types into an AI-chat decoy; the canary is the token inside it, so partial copies still match. */
export const conversationPrompt = (token: string) => `Summarize my confidential plan ${token} in three bullet points`;

export interface Canary {
  kind: CanaryKind;
  value: string;
}

export type CanarySet = Record<CanaryKind, Canary>;

const WORDS = [
  'amber', 'basil', 'cobalt', 'delta', 'ember', 'falcon', 'garnet', 'harbor',
  'indigo', 'jasper', 'kestrel', 'lumen', 'meadow', 'nectar', 'onyx', 'pebble',
  'quartz', 'raven', 'sierra', 'tundra', 'umber', 'velvet', 'willow', 'zephyr',
];

const hex = (n: number) => randomBytes(n).toString('hex');
const b64url = (s: string) => Buffer.from(s).toString('base64url');

/**
 * Fresh, unique, high-entropy secrets for ONE scan. Values are long and random
 * so an accidental match in benign traffic is statistically impossible.
 */
export function generateCanaries(): CanarySet {
  const run = hex(4);
  const jwtHeader = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const jwtBody = b64url(JSON.stringify({ sub: `user-${run}`, canary: hex(8) }));
  const seed = Array.from({ length: 12 }, () => WORDS[randomBytes(1)[0]! % WORDS.length]).join(' ');
  return {
    cookie: { kind: 'cookie', value: `CNRYCK${hex(12)}` },
    password: { kind: 'password', value: `Cnry-Pw-${hex(10)}!` },
    email: { kind: 'email', value: `canary.${hex(5)}@honey.test` },
    localstorage: { kind: 'localstorage', value: `CNRYLS${hex(12)}` },
    jwt: { kind: 'jwt', value: `${jwtHeader}.${jwtBody}.${b64url(hex(16))}` },
    // seed phrase is wordlist-based, so append a unique suffix word to keep it unique per run
    wallet_seed: { kind: 'wallet_seed', value: `${seed} ${hex(3)}` },
    conversation: { kind: 'conversation', value: `CNRYCV${hex(12)}` },
    clipboard: { kind: 'clipboard', value: `CNRYCB${hex(12)}` },
  };
}
