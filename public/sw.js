// Latchkey offline support. The Passwords and 2FA tools are cached on
// install, so they work without a connection. The Paste page is cached too,
// but pastes themselves need the network (/api/ is never cached). Requests to other
// origins (the Have I Been Pwned breach check on the Passwords page) are never
// intercepted or cached, except the shared stylesheet, which is live on
// adrianlam.com: it goes to the network first and falls back to the copy from
// the last visit. The app switcher's list (adrianlam.com/apps/) is a frame and
// is never cached here. The 2FA page makes no other requests beyond its own files.
//
// Paths with a version in them (assets/<version>/, name.<version>.ext,
// shared/, icons/*.vN.*) never change, so they come from the cache. Everything
// else (the pages, word lists) goes to the network first and falls back to the
// cache offline, so an update is never hidden behind a stale copy.
//
// The word lists (about 1.4 MB) are NOT installed up front: the Passwords page
// fetches them only when someone opens the strength check or makes a
// passphrase, and they're cached then, so they work offline after first use.
// Bump VERSION whenever a file below changes.
const VERSION = 'latchkey-1.4.0';
const PW = 'passwords/assets/2.4.0/';
const FILES = [
  'passwords/', '2fa/', 'paste/', 'manifest.webmanifest', 'favicon.ico',
  'shared/mini.1.2.0.js', 'shared/mini-stats.1.2.0.js',
  'common/latchkey.1.3.0.css', 'common/latchkey.1.3.0.js',
  'icons/icon.v4.svg', 'icons/favicon.v4.ico', 'icons/apple-touch-icon.v4.png', 'icons/icon-192.v4.png', 'icons/icon-512.v4.png', 'icons/maskable-512.v4.png',
  PW + 'style.css', PW + 'load-check.js', PW + 'app.js', PW + 'random.js', PW + 'password-gen.js', PW + 'passphrase.js',
  PW + 'strength.js', PW + 'adjacency.js', PW + 'policy.js', PW + 'hibp.js', PW + 'watch.js', PW + 'watch-ui.js',
  '2fa/css/app.2.1.1.css', '2fa/js/otp.2.0.0.js', '2fa/js/app.2.1.0.js', '2fa/vendor/qrcode-4.0.0.js',
  'paste/css/paste.1.0.0.css', 'paste/js/app.1.0.0.js', 'paste/js/crypto.1.0.0.js',
];
const SHARED_CSS = 'https://adrianlam.com/shared/1/mini.css';
const VERSIONED = /^(passwords\/assets\/|shared\/|common\/|icons\/|2fa\/(css|js|vendor)\/|paste\/(css|js)\/)/;

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(VERSION).then((c) => c.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (req.method === 'GET' && url.href === SHARED_CSS) {
    event.respondWith(caches.open(VERSION).then((cache) =>
      fetch(req).then((res) => { if (res.ok || res.type === 'opaque') cache.put(SHARED_CSS, res.clone()); return res; })
        .catch(async () => (await cache.match(SHARED_CSS)) ?? Response.error())));
    return;
  }
  if (req.method !== 'GET' || url.origin !== self.location.origin) return;
  const path = url.pathname.slice(new URL(self.registration.scope).pathname.length);
  // The Paste API (answered by the Worker) is never cached: a paste must come
  // from the server every time, and a burned or expired one must stay gone.
  if (path === 'api' || path.startsWith('api/')) return;

  if (VERSIONED.test(path)) {
    event.respondWith(caches.match(req).then((hit) => hit || fetch(req)));
    return;
  }

  // Pages are cached under their folder ("passwords/", "2fa/", "paste/"), so
  // a navigation to the bare site or an unknown path falls back to Passwords.
  const page = req.mode === 'navigate'
    ? (path.startsWith('2fa') ? '2fa/' : path.startsWith('paste') ? 'paste/' : 'passwords/')
    : null;
  event.respondWith(caches.open(VERSION).then((cache) =>
    fetch(req).then((res) => {
      if (res.ok && !res.redirected) cache.put(page && (path === page || path === page + 'index.html') ? page : req, res.clone());
      return res;
    }).catch(async () =>
      (await cache.match(req, { ignoreSearch: true })) ??
      (page ? cache.match(page) : Response.error()))));
});
