/* Latchkey 1.1.0: bits shared by the Passwords and 2FA pages.
 * - ?solo (same convention as Kibble) shows just the tool: no site bar,
 *   brand or Passwords/2FA switch. If the link also names a tab
 *   (/2fa/?solo#scan, /passwords/?solo#check), the tab bar is hidden too and
 *   only that tab shows. Set before first paint, since this runs in <head>.
 * - S switches between the two tools (outside text fields and dialogs), except
 *   in solo mode.
 * - Registers the offline service worker when the page is served over https
 *   or localhost. Opening public/2fa/index.html from disk still works; it
 *   just skips this.
 * No network requests of its own and no inline styles, so it runs under
 * both pages' strict Content Security Policies. */
(function () {
  'use strict';
  var TABS = ['generate', 'check', 'privacy', 'code', 'scan', 'create', 'test'];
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
    var other = document.querySelector('.lk-switch a:not([aria-current])');
    if (other) { e.preventDefault(); location.href = other.href; }
  });

  var secure = location.protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].indexOf(location.hostname) >= 0;
  if (secure && 'serviceWorker' in navigator) {
    navigator.serviceWorker.register('../sw.js').catch(function () { /* offline use just isn't available */ });
  }
})();
