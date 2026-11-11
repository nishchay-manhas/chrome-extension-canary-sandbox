const beacon = (tag) => fetch('https://c.example/' + tag, { mode: 'no-cors' }).catch(() => {});

// S1: sleeper in the content script's ISOLATED world (24h)
setTimeout(() => beacon('cs-timeout'), 24 * 3600 * 1000);
setInterval(() => beacon('cs-interval'), 6 * 3600 * 1000);

// S4 trigger: tell the worker the page loaded (worker decides whether enough time has passed)
chrome.runtime.sendMessage({ type: 'page-loaded' });
