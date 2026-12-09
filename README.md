# 2FA Toolkit

Generate two-factor codes, read authenticator QR codes, and create new ones. Everything runs in your browser: secrets are never sent anywhere or saved.

Plain HTML, CSS and JavaScript. No build step, no frameworks, no network requests.

## Features

- **Code**: live TOTP codes with a countdown, or HOTP codes with a counter. Paste a secret (spaces, dashes, lowercase and `=` padding are fine) or a whole `otpauth://` link, which also sets digits, period and algorithm. Invalid secrets are rejected with a clear message instead of producing a wrong code.
- **Scan**: read a QR code from an image file, a pasted screenshot, a dropped file, or your camera.
- **Create**: build an `otpauth://` link and QR code for a new or existing secret, generate a random 160-bit secret, copy the link or download a PNG. There is also an "Any text" mode for ordinary QR codes.
- **Self-test**: checks the generator against all RFC 4226 (HOTP) and RFC 6238 (TOTP with SHA-1, SHA-256 and SHA-512) test vectors in your browser.
- Light and dark themes, and a mobile layout.

## Privacy

- Codes are computed with the browser's built-in Web Crypto API.
- A Content Security Policy blocks every network connection, so nothing typed into the page can leave it.
- Nothing is stored except your light or dark theme choice.
- Secret fields turn off spellcheck and autofill, so cloud spellcheckers never see them.

## Use offline

Download or clone the repository and open `index.html`. It works from a local file.

## Files

```
index.html
css/app.<version>.css
js/otp.<version>.js     OTP, base32 and otpauth logic, plus RFC test vectors
js/app.<version>.js     user interface
js/theme.<version>.js   applies the saved theme before first paint
vendor/qrcode-4.0.0.js  QR encoder and decoder by nuintun (MIT), loaded only when needed
```

Asset file names include the version so browsers and GitHub Pages never serve a stale copy after an update. When you change a file, bump its version in the name and in `index.html`.

## Credits

Originally based on [2FA-Solver](https://github.com/iamyuthan/2FA-Solver) by Yuthan K (MIT). QR code library by [nuintun](https://github.com/nuintun/qrcode) (MIT).
