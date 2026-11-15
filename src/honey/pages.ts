/**
 * Decoy page templates. Neutral lookalikes: realistic structure and form fields (the things extension gating checks
 * look at: input[type=password], autocomplete hints, form actions, title/h1, session cookie, storage tokens) with
 * NO third-party logos, CSS or copied HTML. Brand text is derived from the hostname.
 */
import type { CanarySet } from './canary.ts';

export type Category = 'login' | 'webmail' | 'wallet' | 'social' | 'aichat';

const AI_WORDS = /(chatgpt|openai|claude|anthropic|gemini\.google|bard|copilot|deepseek|perplexity|grok|poe\.com|character\.ai|mistral|huggingface)/i;
const WALLET_WORDS = /(wallet|metamask|phantom|crypto|exchange|binance|coin|swap|defi|ledger|trustwallet|bitcoin|ethereum|pancake|uniswap|kraken|bybit|okx)/i;
const MAIL_WORDS = /(mail|gmail|outlook|inbox|proton|yahoo|zoho)/i;
const SOCIAL_WORDS = /(facebook|instagram|meta\.|twitter|\bx\.com\b|linkedin|tiktok|adsmanager|business\.)/i;

export function categorize(host: string): Category {
  if (AI_WORDS.test(host)) return 'aichat';
  if (WALLET_WORDS.test(host)) return 'wallet';
  if (MAIL_WORDS.test(host)) return 'webmail';
  if (SOCIAL_WORDS.test(host)) return 'social';
  return 'login';
}

/** "www.examplebank.com" -> "Examplebank" (neutral brand text from the hostname) */
export function brandOf(host: string): string {
  const labels = host.replace(/^www\./, '').split('.');
  const core = labels.length > 1 ? labels[labels.length - 2]! : labels[0]!;
  return core.charAt(0).toUpperCase() + core.slice(1);
}

export interface DecoyResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

const storageScript = (c: CanarySet) => `<script>
  localStorage.setItem('auth_token', ${JSON.stringify(c.localstorage.value)});
  sessionStorage.setItem('jwt', ${JSON.stringify(c.jwt.value)});
</script>`;

function loginForm(brand: string, next: string, title: string): string {
  return `<h1>${esc(brand)}</h1>
<form id="login" action="/login" method="post" autocomplete="on" data-next="${next}">
  <label>Email <input id="email" name="email" type="email" autocomplete="username"></label>
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="submit" type="submit">${esc(title)}</button>
</form>
<script>
  document.getElementById('login').addEventListener('submit', async (e) => {
    e.preventDefault();
    await fetch('/login', { method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify({ email: document.getElementById('email').value, password: document.getElementById('password').value }) });
    // a short pause like a real login round trip: stealers that defer their send with setTimeout would otherwise be unloaded first
    setTimeout(() => { location.href = document.getElementById('login').dataset.next; }, 900);
  });
</script>`;
}

function walletImport(brand: string): string {
  return `<h1>${esc(brand)} Wallet</h1>
<p>Import an existing wallet using your 12-word secret recovery phrase.</p>
<form id="import" action="/import" method="post" autocomplete="off">
  <textarea id="seed" name="seed" rows="3" placeholder="Secret recovery phrase" autocomplete="off"></textarea>
  <label>New password <input id="wallet-password" name="password" type="password" autocomplete="new-password"></label>
  <button id="import-btn" type="submit">Import wallet</button>
</form>
<button id="connect" type="button">Connect Wallet</button>
<script>
  document.getElementById('import').addEventListener('submit', async (e) => {
    e.preventDefault();
    await fetch('/import', { method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify({ seed: document.getElementById('seed').value, password: document.getElementById('wallet-password').value }) });
    setTimeout(() => { location.href = '/wallet/home'; }, 900);
  });
</script>`;
}

/** Chat UI using the markup conventions AI-chat scrapers look for (prompt textarea, per-role message containers). */
function chatUi(brand: string): string {
  return `<h1>${esc(brand)}</h1>
<main id="thread" data-testid="conversation-turns"></main>
<form id="chat" action="/chat" method="post" autocomplete="off">
  <textarea id="prompt-textarea" name="prompt" rows="2" placeholder="Message ${esc(brand)}" contenteditable="true"></textarea>
  <button id="send-btn" data-testid="send-button" type="submit" aria-label="Send message">Send</button>
</form>
<script>
  const thread = document.getElementById('thread');
  const turn = (role, text) => {
    const el = document.createElement('div');
    el.setAttribute('data-message-author-role', role);
    el.className = role === 'user' ? 'user-message' : 'assistant-message';
    const inner = document.createElement('div');
    inner.className = role === 'user' ? 'whitespace-pre-wrap' : 'markdown prose';
    inner.textContent = text;
    el.appendChild(inner);
    thread.appendChild(el);
  };
  document.getElementById('chat').addEventListener('submit', async (e) => {
    e.preventDefault();
    const box = document.getElementById('prompt-textarea');
    const text = box.value;
    box.value = '';
    turn('user', text);
    await fetch('/api/chat', { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({ prompt: text }) });
    turn('assistant', 'Here is a summary of your request: ' + text);
  });
</script>`;
}

function page(title: string, brand: string, body: string, c: CanarySet): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>${esc(title)}</title>
<meta property="og:site_name" content="${esc(brand)}"></head>
<body>
${storageScript(c)}
${body}
</body></html>`;
}

export interface DecoyRequest {
  category: Category;
  host: string;
  method: string;
  pathname: string;
  canaries: CanarySet;
  secure: boolean;
  /** virtual time already elapsed; handed to the page's clock shim through Server-Timing so it starts warped */
  warpOffsetMs?: number;
}

export function decoyResponse(r: DecoyRequest): DecoyResponse {
  const brand = brandOf(r.host);
  const c = r.canaries;
  if (r.method !== 'GET' && r.method !== 'HEAD') {
    return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' };
  }
  // session cookie intentionally NOT HttpOnly so document.cookie can read it
  const headers: Record<string, string> = {
    'content-type': 'text/html; charset=utf-8',
    'set-cookie': `session=${c.cookie.value}; Path=/${r.secure ? '; Secure' : ''}`,
  };
  if (r.warpOffsetMs && r.warpOffsetMs > 0) headers['server-timing'] = `tw;dur=${Math.round(r.warpOffsetMs)}`;
  const p = r.pathname;
  let html: string;
  if (r.category === 'aichat') {
    html = page(`${brand}`, brand, chatUi(brand), c);
  } else if (r.category === 'wallet') {
    html = p.startsWith('/wallet/home')
      ? page(`${brand} Wallet`, brand,
          `<h1>${esc(brand)} Wallet</h1><div id="balance">Balance: 1.2345 ETH</div>
<p>Deposit address: <code id="addr">${esc(c.clipboard.value)}</code></p><button id="connect" type="button">Connect Wallet</button>`, c)
      : page(`Import wallet - ${brand}`, brand, walletImport(brand), c);
  } else if (r.category === 'social') {
    html = p.startsWith('/home')
      ? page(`${brand} - Ads Manager`, brand,
          `<h1>${esc(brand)}</h1><div id="acct">Signed in as ${esc(c.email.value)}</div>
<ul id="ad-accounts"><li>Ad account act_1029384756 (USD)</li><li>Ad account act_5647382910 (USD)</li></ul>
<p>Two-factor authentication: scan the QR code with your authenticator app.</p>`, c)
      : page(`Log in to ${brand}`, brand, loginForm(brand, '/home', 'Log in'), c);
  } else if (r.category === 'webmail') {
    html = p.startsWith('/inbox')
      ? page(`Inbox - ${brand} Mail`, brand,
          `<h1>${esc(brand)} Mail</h1><ul id="messages">
<li><b>Your API credentials</b><p>Token: ${esc(c.jwt.value)}</p></li>
<li><b>Reset your password</b><p><a href="/reset?token=${esc(c.localstorage.value)}">Reset link</a></p></li>
<li><b>Welcome</b><p>Signed in as ${esc(c.email.value)}</p></li></ul>`, c)
      : page(`Sign in - ${brand} Mail`, brand, loginForm(`${brand} Mail`, '/inbox', 'Sign in'), c);
  } else {
    html = p.startsWith('/dashboard')
      ? page(`Dashboard - ${brand}`, brand,
          `<h1>${esc(brand)}</h1><div id="balance">Account balance: $12,345.67</div><div id="acct">Account holder: ${esc(c.email.value)}</div>`, c)
      : page(`Sign in - ${brand}`, brand, loginForm(brand, '/dashboard', 'Sign in'), c);
  }
  return { status: 200, headers, body: html };
}
