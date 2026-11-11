// Runs in the page's MAIN world (manifest "world": "MAIN"), the realistic MV3 way to run code in the page.
window.__mainRan = 1;
fetch('https://c.example/main-now', { mode: 'no-cors' }).catch(() => {});
setTimeout(() => fetch('https://c.example/main-timeout', { mode: 'no-cors' }).catch(() => {}), 24 * 3600 * 1000);
