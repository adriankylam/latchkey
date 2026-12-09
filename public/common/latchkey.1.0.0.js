/* Latchkey 1.0.0: bits shared by the Passwords and 2FA pages.
 * - S switches between the two tools (outside text fields and dialogs).
 * - Registers the offline service worker when the page is served over https
 *   or localhost. Opening public/2fa/index.html from disk still works; it
 *   just skips this.
 * No network requests of its own and no inline styles, so it runs under
 * both pages' strict Content Security Policies. */
(function () {
  'use strict';
  function typing(t) {
    return t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));
  }
  document.addEventListener('keydown', function (e) {
    if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
    if ((e.key !== 's' && e.key !== 'S') || typing(e.target) || document.querySelector('dialog[open]')) return;
    var other = document.querySelector('.lk-switch a:not([aria-current])');
    if (other) { e.preventDefault(); location.href = other.href; }
  });

  var secure = location.protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].indexOf(location.hostname) >= 0;
  if (secure && 'serviceWorker' in navigator) {
    navigator.serviceWorker.register('../sw.js').catch(function () { /* offline use just isn't available */ });
  }
})();
