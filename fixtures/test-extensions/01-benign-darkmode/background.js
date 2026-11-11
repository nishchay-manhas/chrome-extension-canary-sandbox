// Benign: only a non-sensitive version ping.
chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === 'applied') {
    fetch('https://telemetry.darkmode.example/ping', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ version: '1.0' }),
    }).catch(() => {});
  }
});
