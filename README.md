<p align="center"><img src="public/icons/icon.v3.svg" width="72" alt=""></p>

<h1 align="center">Latchkey</h1>

<p align="center">Make and check passwords, and generate 2FA codes. Everything runs in your browser.</p>

Latchkey combines two earlier apps, **PassCheck** and **2FA Toolkit**, under one name and one install. Plain HTML, CSS and JavaScript, with no build step, no frameworks and no analytics.

## Two tools, two pages

| Page | Tabs | Network |
| --- | --- | --- |
| `/passwords/` | Generate, Check, Privacy | This site, plus `api.pwnedpasswords.com` for the optional breach check |
| `/2fa/` | Code, Scan, Create, Self-test | **No data sent.** `connect-src 'none'`; only loads the shared stylesheet (and, when opened, the app switcher's list) from adrianlam.com |

They are separate pages, not tabs on one page, so each keeps its own Content Security Policy. The 2FA page still can't contact any server, even though the Passwords page may talk to Have I Been Pwned. The header switch (or <kbd>S</kbd>) moves between them. `/` opens Passwords.

**Solo links.** Add `?solo` to show just the tool, with no site bar, brand or switch (the same convention as Kibble). Add a tab to show only that tab, without the tab bar: `/passwords/?solo#generate`, `/passwords/?solo#check`, `/2fa/?solo#code`, `/2fa/?solo#scan`, `/2fa/?solo#create`, `/2fa/?solo#test`.

## Features

**Passwords** (formerly PassCheck)
- **Passwords** with a 4 to 128 length slider, character-type toggles, an editable symbol set, and options to avoid look-alikes, use every type, start with a letter, or avoid repeated neighbours.
- **Passphrases** from the EFF large word list, with a **Diceware mode** for real dice rolls.
- **Templates** such as `Cvcvcvc-99-cvcvcvC`, and **bulk generation** of up to 1,000 as `.txt` or `.csv`.
- **Strength estimate in the style of zxcvbn** with a highlighted breakdown, crack times for five attack scenarios, and a **policy checker** (NIST SP 800-63B-4, PCI DSS 4.0, classic complexity or your own rules).
- **Breach check** with Have I Been Pwned. Only the first 5 characters of the password's SHA-1 hash are sent ([k-anonymity](https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange)), with padding, and the match is done locally. A "What was sent?" panel shows the exact request.

**2FA** (formerly 2FA Toolkit)
- **Code**: live TOTP codes with a countdown, or HOTP codes with a counter, from a secret or a whole `otpauth://` link.
- **Scan**: read a QR code from an image, a pasted screenshot, a dropped file or your camera.
- **Create**: build an `otpauth://` link and QR code, generate a random 160-bit secret, copy the link or download a PNG. Also makes ordinary QR codes.
- **Self-test**: checks the generator against every RFC 4226 and RFC 6238 test vector in your browser.

**Both**
- Work offline as one installable app (only the breach check needs a connection).
- Light, dark and system themes, and keyboard shortcuts (press <kbd>?</kbd>).

## Privacy

- Nothing you type is stored. Only settings (theme, generator options, policy choice) are saved in `localStorage`.
- No cookies, analytics, third-party scripts, styles or fonts.
- 2FA secrets are computed with the browser's Web Crypto API and can't leave the page. Spellcheck and autofill are off on secret fields.

## Running it

```sh
python3 -m http.server 8080 -d public   # then open http://localhost:8080/passwords/
```

or `npx wrangler dev`, which also applies `_headers` and `_redirects`. The 2FA page also works straight from disk: open `public/2fa/index.html`.

## Files

```
wrangler.jsonc                    Cloudflare Workers config (static assets only, no Worker script)
public/_headers                   per-page CSPs and cache rules
public/_redirects                 / → /passwords/
public/sw.js                      offline cache for both pages
public/manifest.webmanifest
public/passwords/index.html
public/passwords/assets/<version>/  Passwords code and styles (strength.js, hibp.js, policy.js, …)
public/passwords/data/            word lists (see data/SOURCES.md)
public/2fa/index.html
public/2fa/js/otp.<version>.js    OTP, base32 and otpauth logic, plus RFC test vectors
public/2fa/js/app.<version>.js    2FA user interface
public/2fa/css/app.<version>.css
public/2fa/vendor/qrcode-4.0.0.js QR encoder and decoder by nuintun (MIT), loaded only when needed
public/common/latchkey.<version>.*  header brand, Passwords/2FA switch, S shortcut, service worker registration
public/shared/                    script for the site bar, ? dialog, theme toggle and app switcher, copied
                                  from github.com/adriankylam/mini-apps-shared (don't edit here). The shared
                                  stylesheet is the live one at adrianlam.com/shared/1/mini.css
public/icons/                     the adrianlam.com dog with the Latchkey key badge
tests/logic.test.mjs              unit tests for the Passwords logic
```

## Releasing a change

Every CSS and JS file has a version in its path, and those paths are cached for a year and served from the service worker's cache, so a changed file needs a new path. Copy or rename it (for example `passwords/assets/2.3.1/`), update the references in the page, `sw.js` and `tests/logic.test.mjs`, and bump `VERSION` in `sw.js`. Pages and word lists are fetched network-first, so they update on the next visit.

## Deploy

A static-assets-only Worker, deployed by Workers Builds on every push to `main` (build command empty, deploy command `npx wrangler deploy`). Workers Builds doesn't build PR branches, so check a branch with `npx wrangler deploy --dry-run`. The repo was renamed from `2fa-toolkit` to `latchkey` (10 Dec 2026; GitHub redirects the old name). The Worker is named `latchkey` (was `2fa-toolkit`); its name in the dashboard and in `wrangler.jsonc` must match.

## Tests on every push

`.github/workflows/test.yml` runs the unit tests (`npm test`), then `.github/smoke.mjs`, which opens both pages in headless Chrome at desktop and phone sizes, in light and dark, and fails on any console error. `.github/smoke-extra.mjs` also runs the 2FA self-test, checks that the 2FA page requests nothing from another origin except the shared stylesheet and app list on adrianlam.com, checks the app switcher's position, and checks the <kbd>S</kbd> switch and `?solo` links. Locally: `npm install --no-save playwright-core`, then `node .github/smoke.mjs public .github/smoke-extra.mjs passwords/,2fa/` (set `CHROME_PATH` if Chrome isn't in the usual place).

## Credits

2FA was originally based on [2FA-Solver](https://github.com/iamyuthan/2FA-Solver) by Yuthan K (MIT). QR code library by [nuintun](https://github.com/nuintun/qrcode) (MIT). The strength estimator is an independent implementation of the approach in [zxcvbn](https://github.com/dropbox/zxcvbn) by Dan Wheeler (MIT). Word list sources and licenses are in [public/passwords/data/SOURCES.md](public/passwords/data/SOURCES.md). Breach data comes from [Have I Been Pwned](https://haveibeenpwned.com/Passwords) (CC BY 4.0).

## License

MIT
