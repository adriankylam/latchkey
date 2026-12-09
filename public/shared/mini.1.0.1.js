/*
 * Mini-apps shared script v1.0.1
 * Master copy: see SHARED.md. Do not edit an app's copy directly.
 *
 * Load it in <head> as a normal (not module, not deferred) script so the saved
 * theme is applied before first paint:
 *   <script src="shared/mini.1.0.1.js"></script>
 * Optional: data-legacy-key="app:settings" migrates a theme the app saved
 * before it used this script (a "light"/"dark" string, or JSON with .theme).
 *
 * Theme modes are "system", "light" and "dark". The mode is stored in
 * localStorage under "mini:theme" and shown as <html data-theme="light|dark">
 * (no attribute means follow the system). No network requests, no inline
 * styles, so it works under strict Content Security Policies.
 *
 * API for app code:
 *   MiniTheme.get()        -> "system" | "light" | "dark"
 *   MiniTheme.set(mode)
 *   MiniTheme.cycle()      system -> light -> dark -> system
 *   MiniTheme.resolved()   -> "light" | "dark" (what is showing now)
 *   document.addEventListener("mini:theme", e => e.detail.mode / e.detail.resolved)
 */
(function () {
  'use strict';

  var KEY = 'mini:theme';
  var MODES = ['system', 'light', 'dark'];
  var LABEL = { system: 'System', light: 'Light', dark: 'Dark' };
  var root = document.documentElement;
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  var script = document.currentScript;
  var mode = 'system';

  function read() {
    try {
      var saved = localStorage.getItem(KEY);
      if (MODES.indexOf(saved) >= 0) return saved;
      var legacyKey = script && script.getAttribute('data-legacy-key');
      if (legacyKey) {
        var raw = localStorage.getItem(legacyKey);
        var value = raw;
        try { var parsed = JSON.parse(raw); value = parsed && typeof parsed === 'object' ? parsed.theme : parsed; } catch (e) { /* plain string */ }
        if (MODES.indexOf(value) >= 0) {
          localStorage.setItem(KEY, value);
          return value;
        }
      }
    } catch (e) { /* storage unavailable: follow the system */ }
    return 'system';
  }

  function resolved() {
    if (mode === 'light' || mode === 'dark') return mode;
    return media && media.matches ? 'dark' : 'light';
  }

  function paintMeta() {
    var metas = document.querySelectorAll('meta[name="theme-color"]');
    if (!metas.length || !document.body) return;
    var colour = getComputedStyle(root).getPropertyValue('--mini-surface').trim();
    if (!colour) return;
    for (var i = 0; i < metas.length; i++) metas[i].setAttribute('content', colour);
  }

  function paintButtons() {
    var next = MODES[(MODES.indexOf(mode) + 1) % MODES.length];
    var buttons = document.querySelectorAll('[data-mini-theme]');
    for (var i = 0; i < buttons.length; i++) {
      var b = buttons[i];
      b.setAttribute('data-mode', mode);
      b.setAttribute('aria-label', 'Theme: ' + LABEL[mode] + '. Switch to ' + LABEL[next] + '.');
      b.title = 'Theme: ' + LABEL[mode] + ' (click for ' + LABEL[next] + ')';
      var label = b.querySelector('.mini-theme-label');
      if (label) label.textContent = LABEL[mode];
    }
  }

  function apply(fire) {
    if (mode === 'system') root.removeAttribute('data-theme');
    else root.setAttribute('data-theme', mode);
    paintButtons();
    paintMeta();
    if (fire) {
      var detail = { mode: mode, resolved: resolved() };
      var event;
      try { event = new CustomEvent('mini:theme', { detail: detail }); }
      catch (e) { event = document.createEvent('CustomEvent'); event.initCustomEvent('mini:theme', false, false, detail); }
      document.dispatchEvent(event);
    }
  }

  function set(next) {
    if (MODES.indexOf(next) < 0) next = 'system';
    mode = next;
    // "system" is stored too, so an old app setting is never migrated again.
    try { localStorage.setItem(KEY, mode); } catch (e) { /* not saved, still applied */ }
    apply(true);
  }

  window.MiniTheme = {
    get: function () { return mode; },
    set: set,
    cycle: function () { set(MODES[(MODES.indexOf(mode) + 1) % MODES.length]); },
    resolved: resolved
  };

  mode = read();
  apply(false);

  if (media) {
    var onSystemChange = function () { if (mode === 'system') apply(true); };
    if (media.addEventListener) media.addEventListener('change', onSystemChange);
    else if (media.addListener) media.addListener(onSystemChange);
  }

  // Another tab of the same app changed the theme.
  window.addEventListener('storage', function (e) {
    if (e.key === KEY || e.key === null) { mode = read(); apply(true); }
  });

  function wire() {
    document.addEventListener('click', function (e) {
      var target = e.target && e.target.closest ? e.target.closest('[data-mini-theme]') : null;
      if (target) window.MiniTheme.cycle();
    });
    apply(false);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
  else wire();
})();
