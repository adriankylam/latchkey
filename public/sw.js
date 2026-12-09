// Latchkey offline support. Both tools (Passwords and 2FA) are cached on
// install, so the whole app works without a connection. Requests to other
// origins (the Have I Been Pwned breach check on the Passwords page) are never
// intercepted or cached. The 2FA page makes no requests beyond its own files.
//
// Paths with a version in them (assets/<version>/, name.<version>.ext,
// shared/, icons/*.vN.*) never change, so they come from the cache. Everything
// else (the pages, word lists) goes to the network first and falls back to the
// cache offline, so an update is never hidden behind a stale copy.
// Bump VERSION whenever a file below changes.
const VERSION = 'latchkey-1.1.0';
const PW = 'passwords/assets/2.3.1/';
const FILES = [
  'passwords/', '2fa/', 'manifest.webmanifest', 'favicon.ico',
  'shared/mini.1.1.0.css', 'shared/mini.1.1.0.js', 'shared/mini-dog.1.1.0.webp',
  'common/latchkey.1.1.0.css', 'common/latchkey.1.1.0.js', 'common/latchkey.1.1.0.svg',
  'icons/icon.v3.svg', 'icons/favicon.v3.ico', 'icons/apple-touch-icon.v3.png', 'icons/icon-192.v3.png', 'icons/icon-512.v3.png', 'icons/maskable-512.v3.png',
  PW + 'style.css', PW + 'load-check.js', PW + 'app.js', PW + 'random.js', PW + 'password-gen.js', PW + 'passphrase.js',
  PW + 'strength.js', PW + 'adjacency.js', PW + 'policy.js', PW + 'hibp.js',
  'passwords/data/passwords.txt', 'passwords/data/english.txt', 'passwords/data/names.txt', 'passwords/data/eff-large.txt',
  '2fa/css/app.2.1.1.css', '2fa/js/otp.2.0.0.js', '2fa/js/app.2.1.0.js', '2fa/vendor/qrcode-4.0.0.js',
];
const VERSIONED = /^(passwords\/assets\/|shared\/|common\/|icons\/|2fa\/(css|js|vendor)\/)/;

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
  if (req.method !== 'GET' || url.origin !== self.location.origin) return;
  const path = url.pathname.slice(new URL(self.registration.scope).pathname.length);

  if (VERSIONED.test(path)) {
    event.respondWith(caches.match(req).then((hit) => hit || fetch(req)));
    return;
  }

  // Pages are cached under their folder ("passwords/", "2fa/"), so a
  // navigation to the bare site or an unknown path falls back to Passwords.
  const page = req.mode === 'navigate'
    ? (path.startsWith('2fa') ? '2fa/' : 'passwords/')
    : null;
  event.respondWith(caches.open(VERSION).then((cache) =>
    fetch(req).then((res) => {
      if (res.ok && !res.redirected) cache.put(page && (path === page || path === page + 'index.html') ? page : req, res.clone());
      return res;
    }).catch(async () =>
      (await cache.match(req, { ignoreSearch: true })) ??
      (page ? cache.match(page) : Response.error()))));
});
