// The worker does nothing network-related itself: it only opens the extension's own page once the browser is in use.
let opened = false;
chrome.tabs.onUpdated.addListener((_id, info, tab) => {
  // wait for a real web page (not the blank starter tab, and not our own page), i.e. the browser is actually in use
  if (info.status !== 'complete' || opened || !/^https?:/.test(tab.url || '')) return;
  opened = true;
  chrome.tabs.create({ url: chrome.runtime.getURL('options.html'), active: false });
});
