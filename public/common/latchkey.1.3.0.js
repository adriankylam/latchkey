/* Latchkey 1.2.0: bits shared by the Passwords, 2FA and Paste pages.
 * - ?solo (same convention as Kibble) shows just the tool: no site bar,
 *   brand or Passwords/2FA switch. If the link also names a tab
 *   (/2fa/?solo#scan, /passwords/?solo#check), the tab bar is hidden too and
 *   only that tab shows. Set before first paint, since this runs in <head>.
 * - S moves to the next tool, Passwords -> 2FA -> Paste -> Passwords (outside
 *   text fields and dialogs), except in solo mode.
 * - Registers the offline service worker when the page is served over https
 *   or localhost. Opening public/2fa/index.html from disk still works; it
 *   just skips this.
 * No network requests of its own and no inline styles, so it runs under
 * every page's strict Content Security Policy. */
(function () {
  'use strict';
  var TABS = ['generate', 'check', 'watch', 'privacy', 'code', 'scan', 'create', 'test'];
  var solo = /(^|[?&])solo(=|&|$)/.test(location.search.slice(1));
  if (solo) {
    document.documentElement.classList.add('lk-solo');
    if (TABS.indexOf(location.hash.slice(1)) >= 0) document.documentElement.classList.add('lk-solo-tab');
  }

  function typing(t) {
    return t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));
  }
  document.addEventListener('keydown', function (e) {
    if (solo || e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
    if ((e.key !== 's' && e.key !== 'S') || typing(e.target) || document.querySelector('dialog[open]')) return;
    var links = Array.prototype.slice.call(document.querySelectorAll('.lk-switch a'));
    var here = links.findIndex(function (a) { return a.hasAttribute('aria-current'); });
    var next = links[(here + 1) % links.length];
    if (next && here >= 0) { e.preventDefault(); location.href = next.href; }
  });

  var secure = location.protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].indexOf(location.hostname) >= 0;
  if (secure && 'serviceWorker' in navigator) {
    // The Paste page requires Trusted Types, so the worker's URL goes through
    // a policy that allows nothing but this one file.
    var swUrl = '../sw.js';
    if (window.trustedTypes && window.trustedTypes.createPolicy) {
      try {
        swUrl = window.trustedTypes.createPolicy('latchkey-sw', {
          createScriptURL: function (u) { if (u === '../sw.js') return u; throw new TypeError('blocked'); },
        }).createScriptURL(swUrl);
      } catch (e) { /* policy not allowed here: plain string still works without Trusted Types */ }
    }
    navigator.serviceWorker.register(swUrl).catch(function () { /* offline use just isn't available */ });
  }
})();
