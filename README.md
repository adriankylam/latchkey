# 2FA Toolkit

Generate two-factor codes, read authenticator QR codes, and create new ones. Everything runs in your browser: secrets are never sent anywhere or saved.

Plain HTML, CSS and JavaScript. No build step, no frameworks, no network requests.

## Features

- **Code**: live TOTP codes with a countdown, or HOTP codes with a counter. Paste a secret (spaces, dashes, lowercase and `=` padding are fine) or a whole `otpauth://` link, which also sets digits, period and algorithm. Invalid secrets are rejected with a clear message instead of producing a wrong code.
- **Scan**: read a QR code from an image file, a pasted screenshot, a dropped file, or your camera.
- **Create**: build an `otpauth://` link and QR code for a new or existing secret, generate a random 160-bit secret, copy the link or download a PNG. There is also an "Any text" mode for ordinary QR codes.
- **Self-test**: checks the generator against all RFC 4226 (HOTP) and RFC 6238 (TOTP with SHA-1, SHA-256 and SHA-512) test vectors in your browser.
- Light, dark and system themes, and a mobile layout.

## Privacy

- Codes are computed with the browser's built-in Web Crypto API.
- A Content Security Policy blocks every network connection, so nothing typed into the page can leave it.
- Nothing is stored except your theme choice.
- Secret fields turn off spellcheck and autofill, so cloud spellcheckers never see them.

## Use offline

Download or clone the repository and open `public/index.html`. It works from a local file.

## Files

```
wrangler.jsonc                 Cloudflare Workers config (static assets only)
public/index.html
public/_headers                security and cache headers for Cloudflare
public/css/app.<version>.css
public/js/otp.<version>.js     OTP, base32 and otpauth logic, plus RFC test vectors
public/js/app.<version>.js     user interface
public/shared/                 site bar, ? shortcuts dialog, theme toggle and colours shared by Adrian's mini-apps,
                               copied from github.com/adriankylam/mini-apps-shared (don't edit here)
public/img/icon.<version>.svg  in-page logo (Material Design Icons)
public/icons/                  favicons: the adrianlam.com dog with the 2FA badge
public/vendor/qrcode-4.0.0.js  QR encoder and decoder by nuintun (MIT), loaded only when needed
```

Asset file names include the version so browsers and CDNs never serve a stale copy after an update. When you change a file, bump its version in the file name and in `index.html`. `_headers` caches versioned assets for a year and makes browsers recheck `index.html` on every visit.

## Deploy to Cloudflare Workers

The site is a static-assets-only Worker. There is no build step and no Worker script.

**From the Cloudflare dashboard (deploys on every push to `main`):**

1. Go to **Workers & Pages** → **Create** → **Import a repository**.
2. Connect GitHub if asked, and give Cloudflare access to `2fa-toolkit`.
3. Leave the build command empty. Keep the deploy command as `npx wrangler deploy`.
4. Click **Deploy**. The site appears at `https://2fa-toolkit.<your-subdomain>.workers.dev`.
5. Optional: under the Worker's **Settings** → **Domains & Routes**, add a custom domain.

**From your computer:**

```sh
npx wrangler login
npx wrangler deploy
```

To preview locally first, run `npx wrangler dev` and open the URL it prints.

After deploying, open the **Self-test** tab to confirm that all 28 test vectors pass.

## Credits

Originally based on [2FA-Solver](https://github.com/iamyuthan/2FA-Solver) by Yuthan K (MIT). QR code library by [nuintun](https://github.com/nuintun/qrcode) (MIT). Icon: `two-factor-authentication` from [Material Design Icons](https://pictogrammers.com/library/mdi/) (Apache 2.0).

## Tests on every push

`.github/workflows/test.yml` runs on every push: the app's own tests, if it has any, then `.github/smoke.mjs`, which opens the page in headless Chrome at desktop and phone sizes, in light and dark, and fails on any console error. To run it locally: `npm install --no-save playwright-core` and `node .github/smoke.mjs <static folder>` (set `CHROME_PATH` if Chrome isn't in the usual place).
