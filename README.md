# Latchkey

Make and check passwords, generate 2FA codes, and share text through encrypted links that expire. Live at **[keys.adrianlam.com](https://keys.adrianlam.com)**.

Latchkey combines two earlier apps, PassCheck and 2FA Toolkit, in one installable app with no analytics.

| Page | Tabs | Network |
| --- | --- | --- |
| `/passwords/` | Generate, Check, Watch, Privacy | This site (including the public breach list from `/api/breaches`), plus `api.pwnedpasswords.com` for the optional breach checks |
| `/2fa/` | Code, Scan, Create, Self-test | **No data sent** (`connect-src 'none'`); only loads the shared stylesheet (and, when opened, the app switcher's list) from adrianlam.com |
| `/paste/` | New paste, open a link | This site's `/api/paste` only, which receives text already encrypted in the browser |

They are separate pages so each keeps its own Content Security Policy: the 2FA page can't contact any server. The header switch (or <kbd>S</kbd>, which moves to the next tool) moves between them, and `/` opens Passwords.

- **Passwords**: passwords, EFF passphrases (with a Diceware mode), templates and bulk generation; a zxcvbn-style strength estimate with crack times; policy checks (NIST SP 800-63B-4, PCI DSS 4.0 or your own); and a Have I Been Pwned breach check that sends only the first 5 characters of the SHA-1 hash, with padding.
- **Breach watch** (Passwords, Watch tab): open a password manager's CSV export (Bitwarden, 1Password, Apple, Chrome, Firefox, KeePassXC, Proton Pass, LastPass, Dashlane) to find passwords seen in breaches, passwords used on more than one login, and sites that have been breached, with "after you last changed this password" when the export has change dates (Firefox, Proton Pass). The file is read in the browser and never uploaded; each password is hashed at once and only the hash is kept in memory. Passwords are checked the same 5-character k-anonymity way. Sites are matched against Have I Been Pwned's public list of breached sites, which the page downloads whole from this site's `/api/breaches` (the Worker fetches and caches it for 6 hours), so no site name is ever looked up. Optionally (off by default) it remembers site names only in `localStorage` and shows breaches added since your last look each time you open the tab. Email lookups (HIBP's paid API) aren't included.
- **2FA**: live TOTP and HOTP codes from a secret or `otpauth://` link, QR scanning from an image, paste or camera, link and QR creation, and a self-test against every RFC 4226 and RFC 6238 test vector.
- **Paste**: an encrypted pastebin in the style of PrivateBin. The browser encrypts the text (AES-256-GCM, a new random 256-bit key per paste) and the key goes in the link after the `#`, which browsers never send, so the server only stores ciphertext. Optional password (PBKDF2-SHA-256, 600,000 rounds, mixed with the link key), expiry from 5 minutes to 30 days, burn after reading (asks before opening, so link previews can't use up the read), a delete button for the sender, up to 512 KB of text. Trusted Types are enforced and decrypted text is only ever set as text.
- **Privacy**: nothing you type is stored, only settings. No cookies, analytics or third-party scripts, styles or fonts. Pages send `Cache-Control: no-transform` so Cloudflare doesn't add its analytics beacon.

Add `?solo` to show just the tool, with no bar, brand or switch. Add a tab to show only that tab: `/passwords/?solo#generate`, `#check`, `/2fa/?solo#code`, `#scan`, `#create`, `#test`.

## Run it locally

Plain HTML, CSS and JavaScript, with no build step and no frameworks.

```sh
npm run dev        # wrangler dev (static files with their _headers, plus /api), then open /passwords/
npx wrangler dev   # also applies _headers and _redirects
```

The 2FA page also works straight from disk (`public/2fa/index.html`).

| Path | What it is |
| --- | --- |
| `public/passwords/` | Passwords page, its code in `assets/<version>/` and word lists in `data/` (sources in `data/SOURCES.md`) |
| `public/2fa/` | 2FA page: OTP logic and test vectors in `js/otp.*.js`, the UI in `js/app.*.js`, the QR library in `vendor/` |
| `public/paste/` | Paste page: encryption in `js/crypto.*.js`, the UI in `js/app.*.js` |
| `src/worker.js` | The Worker behind `/api/paste` (D1 store, expiry, burn after reading, rate limits) and `/api/breaches` (HIBP's public breach list, trimmed and cached) |
| `public/common/` | Header brand, tool switch, <kbd>S</kbd> shortcut and service worker registration |
| `public/shared/` | The shared mini-apps template (see below). Don't edit here |
| `public/_headers`, `_redirects`, `sw.js` | Per-page CSPs and cache rules, `/` → `/passwords/`, and the offline cache (the word lists are cached on first use, not on install) |

**Changing a file.** Every CSS and JS file has a version in its path and is cached for a year, so a changed file needs a new path (for example `passwords/assets/2.4.0/`). Update the references in the page, `sw.js` and `tests/logic.test.mjs`, and bump `VERSION` in `sw.js`.

## Tests

```sh
npm test
npm install --no-save playwright-core
node .github/smoke.mjs public .github/smoke-extra.mjs passwords/,2fa/,paste/
```

`tests/paste.test.mjs` runs the Worker against Node's built-in SQLite standing in for D1, with the real encryption code. The smoke test opens all three pages in headless Chrome (desktop and phone, light and dark) and fails on any console error; `smoke-extra.mjs` also runs the 2FA self-test, checks that the 2FA page requests nothing from another origin except the shared stylesheet and app list on adrianlam.com, checks the app switcher's position, and checks the <kbd>S</kbd> switch and `?solo` links, and on Paste creates and opens pastes (including a burn paste with a password) through the real Worker. Set `CHROME_PATH` if Chrome isn't in the usual place. GitHub Actions runs both on every push.

## Deploy

The Cloudflare Worker `latchkey` (`wrangler.jsonc`), deployed by Workers Builds on every push to `main`. The static files in `public/` are served without running any code. `src/worker.js` runs only for `/api/*` (the Paste store and the breach list). It has no cron: expired pastes are never served and are deleted when the next paste is made. There is no workers.dev address and no preview URLs. Workers Builds doesn't build other branches, so check a branch with `npx wrangler deploy --dry-run`. The repo and Worker were both called `2fa-toolkit` until December 2026; the Worker's name in the dashboard and in `wrangler.jsonc` must match.

**Paste storage.** Paste keeps encrypted pastes in the D1 database `latchkey-paste`, bound as `DB` in `wrangler.jsonc`. The table is created on first use. Without the binding the API answers 503 and the Paste page says storage isn't set up. The two rate limits (`CREATE_LIMIT`, `READ_LIMIT`) need no setup.

## Shared look

The site bar, `?` shortcuts dialog, theme toggle and colours come from Adrian's shared mini-apps template ([mini-apps-shared](https://github.com/adriankylam/mini-apps-shared), private). `public/shared/` is a copy made by its `sync.sh`, with the template version in the file names. From template 1.2.0 the stylesheet and the app switcher load live from [adrianlam.com](https://github.com/adriankylam/adrianlam.com) and only the script is copied; the CSPs then allow `https://adrianlam.com` in `style-src` and `frame-src` only. The icons in `public/icons/` are the adrianlam.com dog with Latchkey's key badge, made by the template's icon generator. Apps carry no GitHub links; credits go in the `?` dialog.

## Credits and licence

MIT (`LICENSE`). 2FA was originally based on [2FA-Solver](https://github.com/iamyuthan/2FA-Solver) by Yuthan K (MIT). QR code library by [nuintun](https://github.com/nuintun/qrcode) (MIT). The strength estimator is an independent implementation of the approach in [zxcvbn](https://github.com/dropbox/zxcvbn) by Dan Wheeler (MIT). Word list sources and licences are in [public/passwords/data/SOURCES.md](public/passwords/data/SOURCES.md). Breach data comes from [Have I Been Pwned](https://haveibeenpwned.com/Passwords) (CC BY 4.0).
