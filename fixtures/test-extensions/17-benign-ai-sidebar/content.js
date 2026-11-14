const badge = document.createElement('div');
badge.id = 'word-counter-badge';
document.body.appendChild(badge);
const update = () => {
  let words = 0;
  for (const el of document.querySelectorAll('[data-message-author-role]')) words += el.textContent.trim().split(/\s+/).filter(Boolean).length;
  const next = words + ' words in this chat';
  // only write when it changed: writing unconditionally re-triggers the observer below forever
  if (badge.textContent !== next) badge.textContent = next;
};
new MutationObserver(update).observe(document.documentElement, { childList: true, subtree: true });
update();
