// Latchkey offline support, through the shared service worker engine
// (shared/mini-sw.X.Y.Z.js, from the mini-apps template; see its README,
// "Offline"). The Passwords and 2FA tools are saved on install, so they work
// without a connection. The Paste page is saved too, but pastes themselves need
// the network: /api/ is never cached, so a burned or expired paste stays gone.
// Requests to other origins (the Have I Been Pwned breach check) are never
// touched, except the live shared stylesheet (network-first, last copy
// offline). The app switcher's list is never cached.
//
// Versioned paths (assets/<version>/, name.<version>.ext, shared/, icons/*.vN.*)
// come from the cache; pages and anything unversioned go to the network first
// and fall back to the saved copy offline. A bare or unknown path offline
// falls back to its tool, or Passwords.
//
// The word lists (about 1.4 MB) are NOT installed up front: the Passwords page
// fetches them only when someone opens the strength check or makes a
// passphrase, and they're saved then, so they work offline after first use.
//
// The engine runs under the /sw.js policy in _headers: script-src 'self' for
// the engine, connect-src https://adrianlam.com for the stylesheet
// (tests/sw-csp.test.mjs keeps them in step).
self.MINI_SW = {
  name: 'latchkey',
  version: '1.4.0',
  pages: ['/passwords/', '/2fa/', '/paste/'],
  files: [
    '/passwords/', '/2fa/', '/paste/', '/manifest.webmanifest', '/favicon.ico',
    '/shared/mini.1.4.0.js', '/shared/mini-stats.1.2.0.js',
    '/common/latchkey.1.3.0.css', '/common/latchkey.1.3.0.js',
    '/icons/icon.v5.svg', '/icons/favicon.v5.ico', '/icons/apple-touch-icon.v5.png', '/icons/icon-192.v5.png', '/icons/icon-512.v5.png', '/icons/maskable-512.v5.png',
    '/passwords/assets/2.4.0/style.css', '/passwords/assets/2.4.0/load-check.js', '/passwords/assets/2.4.0/app.js', '/passwords/assets/2.4.0/random.js', '/passwords/assets/2.4.0/password-gen.js', '/passwords/assets/2.4.0/passphrase.js',
    '/passwords/assets/2.4.0/strength.js', '/passwords/assets/2.4.0/adjacency.js', '/passwords/assets/2.4.0/policy.js', '/passwords/assets/2.4.0/hibp.js', '/passwords/assets/2.4.0/watch.js', '/passwords/assets/2.4.0/watch-ui.js',
    '/2fa/css/app.2.1.1.css', '/2fa/js/otp.2.0.0.js', '/2fa/js/app.2.1.0.js', '/2fa/vendor/qrcode-4.0.0.js',
    '/paste/css/paste.1.0.0.css', '/paste/js/app.1.0.0.js', '/paste/js/crypto.1.0.0.js',
  ],
};
importScripts('/shared/mini-sw.1.0.0.js');
