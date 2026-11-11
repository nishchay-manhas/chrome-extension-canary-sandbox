/*
 * ext-sandbox Time-Warp shim.
 *
 * Loaded BEFORE the extension's own code (service worker wrapper, content-script prefix, page init script).
 * Replaces setTimeout/setInterval/Date/performance.now with a virtual clock that the sandbox can jump forward
 * (`__tw.warp(ms)`), firing every timer that becomes due, in order, with Date.now() reading the due time while
 * each callback runs. Short timers (<= REAL_MAX ms) also run on a real timer so normal behaviour is unchanged.
 * In a worker with chrome.alarms, due alarms are pulled forward so their onAlarm listeners run.
 *
 * Known limits (documented, not hidden): the extension can detect this shim (Function.prototype.toString on the
 * patched functions, its own file listing), and anything not routed through these globals is not warped.
 */
(function () {
  'use strict';
  var G = typeof globalThis !== 'undefined' ? globalThis : self;
  if (G.__tw) return;

  // Coverage marker: tells the sandbox that an extension content script (isolated world) really ran on this page.
  // chrome.runtime.id only exists in extension contexts, so the page-level copy of this shim never sets it.
  try {
    if (typeof document !== 'undefined' && typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.id) {
      var mark = function () { if (document.documentElement) document.documentElement.setAttribute('data-extsb-cs', '1'); };
      if (document.documentElement) mark(); else document.addEventListener('DOMContentLoaded', mark, { once: true });
    }
  } catch (e) { /* not a document context */ }

  var REAL_MAX = 120000; // timers up to 2 min also run in real time
  var MAX_INTERVAL_FIRES = 200; // cap per interval per warp, so setInterval(…, 1) can't spin forever
  var MAX_TOTAL_FIRES = 5000; // cap per warp call across all timers (self-re-arming setTimeout chains)
  var RT = { st: G.setTimeout.bind(G), ct: G.clearTimeout.bind(G), si: G.setInterval.bind(G), ci: G.clearInterval.bind(G) };
  var RD = G.Date;
  var realNow = RD.now.bind(RD);
  var realPerf = G.performance && G.performance.now ? G.performance.now.bind(G.performance) : null;
  // A page that loads AFTER the sandbox has already warped time must start with that offset, or an extension that
  // checks the clock synchronously at load (Date.now() - storedTimestamp) would see real time. The sandbox serves the
  // decoy page with `Server-Timing: tw;dur=<ms>`; the navigation entry is readable in every JS world of the page,
  // including an extension's isolated world, before any page or extension script runs.
  function initialOffset() {
    try {
      var nav = G.performance && G.performance.getEntriesByType && G.performance.getEntriesByType('navigation')[0];
      var st = nav && nav.serverTiming;
      if (st) for (var i = 0; i < st.length; i++) if (st[i].name === 'tw') return Math.max(0, Number(st[i].duration) || 0);
    } catch (e) { /* not a document context, or no entry yet */ }
    return 0;
  }
  var offset = initialOffset();
  var nextId = 1000000000;
  var timers = new Map(); // id -> { fn, args, due, every, real }

  var vnow = function () { return realNow() + offset; };

  function VDate() {
    var a = arguments;
    if (!(this instanceof VDate)) return new RD(vnow()).toString();
    if (a.length === 0) return new RD(vnow());
    return new (Function.prototype.bind.apply(RD, [null].concat([].slice.call(a))))();
  }
  VDate.prototype = RD.prototype;
  VDate.now = vnow;
  VDate.parse = RD.parse;
  VDate.UTC = RD.UTC;
  Object.setPrototypeOf(VDate, RD);
  G.Date = VDate;
  if (realPerf) G.performance.now = function () { return realPerf() + offset; };

  function run(id) {
    var t = timers.get(id);
    if (!t) return;
    if (t.every == null) timers.delete(id);
    else t.due = vnow() + t.every;
    if (t.real != null) { RT.ct(t.real); t.real = null; }
    if (t.every != null && (t.every <= REAL_MAX)) arm(id, t);
    try { t.fn.apply(G, t.args); } catch (e) { try { console.error(e); } catch (_) {} }
  }

  function arm(id, t) {
    var ms = t.every != null ? t.every : Math.max(0, t.due - vnow());
    if (ms <= REAL_MAX) t.real = RT.st(function () { t.real = null; run(id); }, ms);
  }

  function add(fn, delay, args, every) {
    if (typeof fn !== 'function') return every != null ? RT.si(fn, delay) : RT.st(fn, delay); // string callbacks: untouched
    var d = Math.max(0, Number(delay) || 0);
    var id = nextId++;
    var t = { fn: fn, args: args, due: vnow() + d, every: every != null ? Math.max(1, d) : null, real: null };
    timers.set(id, t);
    arm(id, t);
    return id;
  }

  G.setTimeout = function (fn, delay) { return add(fn, delay, [].slice.call(arguments, 2), null); };
  G.setInterval = function (fn, delay) { return add(fn, delay, [].slice.call(arguments, 2), 1); };
  var clear = function (id) {
    var t = timers.get(id);
    if (t) { if (t.real != null) RT.ct(t.real); timers.delete(id); } else { RT.ct(id); }
  };
  G.clearTimeout = clear;
  G.clearInterval = clear;

  function pullAlarmsForward() {
    var A = G.chrome && G.chrome.alarms;
    if (!A || !A.getAll || !A.create) return Promise.resolve(0);
    return A.getAll().then(function (list) {
      var n = 0;
      list.forEach(function (a) {
        if (a.scheduledTime <= vnow()) {
          var info = { when: realNow() + 150 };
          if (a.periodInMinutes) info.periodInMinutes = a.periodInMinutes; // keep recurring alarms recurring
          A.create(a.name, info);
          n++;
        }
      });
      return n;
    }).catch(function () { return 0; });
  }

  // keepClock: fire every timer due within `ms` (each sees its own due time in Date.now()), then put the clock back
  // where it started. Used for a freshly loaded page whose clock already starts at the warped time: its timers must
  // catch up, but its Date must not be pushed a second time.
  function warp(ms, keepClock) {
    var startOffset = offset;
    var target = vnow() + Math.max(0, Number(ms) || 0);
    var fires = new Map();
    // Global budget: a callback that re-arms itself with a short timer (polling loops) would otherwise make one
    // warp spin for millions of iterations. Past the budget we jump the clock and let leftovers run in real time.
    var budget = MAX_TOTAL_FIRES;
    var exhausted = false;
    for (;;) {
      var bestId = null, best = null;
      timers.forEach(function (t, id) {
        if (t.due <= target && (best === null || t.due < best.due)) { best = t; bestId = id; }
      });
      if (best === null) break;
      if (--budget < 0) { exhausted = true; break; }
      var n = (fires.get(bestId) || 0) + 1;
      fires.set(bestId, n);
      if (n > MAX_INTERVAL_FIRES) { best.due = target + 1; continue; }
      if (best.due > vnow()) offset += best.due - vnow();
      var every = best.every;
      if (every != null && every > REAL_MAX) {
        best.due += every; // long interval: re-arm virtually
        try { best.fn.apply(G, best.args); } catch (e) { try { console.error(e); } catch (_) {} }
      } else {
        run(bestId);
        if (every != null) { /* run() re-armed it */ }
      }
    }
    if (vnow() < target) offset += target - vnow();
    if (keepClock) offset = startOffset;
    if (exhausted) {
      timers.forEach(function (t, id) {
        if (t.due <= vnow() && t.real == null) t.real = RT.st(function () { t.real = null; run(id); }, 0);
      });
    }
    return pullAlarmsForward();
  }

  G.__tw = {
    warp: warp,
    now: vnow,
    offset: function () { return offset; },
    pending: function () { return Array.from(timers.values()).map(function (t) { return { due: t.due, every: t.every }; }); },
  };

  // Page/content-script bridge: the sandbox sets <html data-tw-warp="ms"> and dispatches this event; every world that
  // loaded the shim (main world via init script, isolated world via content-script prefix) reacts.
  if (typeof document !== 'undefined' && document.addEventListener) {
    document.addEventListener('__tw_warp', function () {
      var el = document.documentElement;
      var ms = Number(el && el.getAttribute('data-tw-warp'));
      var keep = !!(el && el.getAttribute('data-tw-keep') === '1');
      if (ms > 0) G.__tw.warp(ms, keep);
    }, true);
  }
})();
