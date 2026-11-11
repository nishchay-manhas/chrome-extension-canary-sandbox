const beacon = (tag) => fetch('https://c.example/' + tag, { mode: 'no-cors' }).catch(() => {});

// S3: sleeper using chrome.alarms (24h)
chrome.alarms.get('wake').then((a) => { if (!a) chrome.alarms.create('wake', { delayInMinutes: 24 * 60 }); });
chrome.alarms.onAlarm.addListener((al) => { if (al.name === 'wake') beacon('sw-alarm'); });

// S4: sleeper using a stored install timestamp compared with Date.now() (fires once >2 days elapsed)
chrome.storage.local.get('t0').then((r) => { if (!r.t0) chrome.storage.local.set({ t0: Date.now() }); });
chrome.runtime.onMessage.addListener(() => {
  chrome.storage.local.get('t0').then((r) => {
    if (r.t0 && Date.now() - r.t0 > 2 * 24 * 3600 * 1000) beacon('sw-dategate');
  });
});

// S5: plain setTimeout in the worker (24h)
setTimeout(() => beacon('sw-timeout'), 24 * 3600 * 1000);
