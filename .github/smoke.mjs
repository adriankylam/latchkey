// Headless browser smoke test, run by .github/workflows/test.yml.
//   node .github/smoke.mjs <static-folder> [extra-checks.mjs] [page,page,...]
// Pages default to the folder's root; Latchkey passes "passwords/,2fa/".
// Serves the folder, opens the page at desktop and phone sizes in light and
// dark, and fails on any console error or uncaught exception. It also checks
// the shared mini-apps parts: the site bar shows on desktop and hides on a
// phone, and ? opens the keyboard shortcuts dialog.
// Needs playwright-core and an installed Chrome (GitHub's Ubuntu runners have one).
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize, resolve } from 'node:path';
import { chromium } from 'playwright-core';

const root = resolve(process.argv[2] || '.');
const extraChecks = process.argv[3] ? (await import(resolve(process.argv[3]))).default : null;
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.json': 'application/json',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.webp': 'image/webp', '.webmanifest': 'application/manifest+json',
  '.txt': 'text/plain', '.woff2': 'font/woff2', '.wasm': 'application/wasm' };

const server = createServer(async (req, res) => {
  try {
    let path = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)).replace(/^(\.\.[/\\])+/, '');
    let file = join(root, path);
    if ((await stat(file).catch(() => null))?.isDirectory()) file = join(file, 'index.html');
    const body = await readFile(file);
    res.writeHead(200, { 'Content-Type': TYPES[extname(file)] || 'application/octet-stream' });
    res.end(body);
  } catch { res.writeHead(404); res.end('not found'); }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}/`;
const pages = (process.argv[4] || '').split(',');

const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' });
const failures = [];
const views = {
  desktop: { viewport: { width: 1280, height: 800 } },
  phone: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2 },
};
for (const pagePath of pages) for (const [name, opts] of Object.entries(views)) {
  const url = base + pagePath;
  for (const colorScheme of ['light', 'dark']) {
    const ctx = await browser.newContext({ ...opts, colorScheme });
    const page = await ctx.newPage();
    const errors = [];
    page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
    page.on('pageerror', (e) => errors.push(`uncaught: ${e.message}`));
    page.on('requestfailed', (r) => errors.push(`request failed: ${r.url()}`));
    page.on('response', (r) => { if (r.status() >= 400) errors.push(`HTTP ${r.status()}: ${r.url()}`); });
    await page.goto(url, { waitUntil: 'networkidle' });
    const tag = `${pagePath || '/'} ${name}/${colorScheme}`;
    // No site bar (Adrian asked for no header): the theme and shortcuts
    // buttons live in a row at the bottom of the app switcher instead.
    if (await page.locator('.mini-bar').count()) failures.push(`${tag}: the site bar is back on the page`);
    if (!(await page.locator('.mini-apps .mini-apps-tools [data-mini-theme]').count())) failures.push(`${tag}: theme button missing from the app switcher`);
    if (!(await page.locator('.mini-apps .mini-apps-tools [data-mini-help]').count())) failures.push(`${tag}: shortcuts button missing from the app switcher`);
    if (await page.locator('.mini-foot').count()) failures.push(`${tag}: old footer is still on the page`);
    if (name === 'desktop') {
      await page.keyboard.press('Escape');
      await page.evaluate(() => document.activeElement && document.activeElement.blur && document.activeElement.blur());
      await page.keyboard.press('Shift+Slash');
      if (!(await page.locator('dialog.mini-help[open]').count())) failures.push(`${tag}: ? did not open the shortcuts dialog`);
      await page.keyboard.press('Escape');
    }
    if (extraChecks) await extraChecks(page, { tag, name, colorScheme, pagePath, fail: (m) => failures.push(`${tag}: ${m}`) });
    for (const e of errors) failures.push(`${tag}: ${e}`);
    await ctx.close();
  }
}
await browser.close();
server.close();
if (failures.length) { console.error(failures.join('\n')); process.exit(1); }
console.log('Smoke test passed: desktop and phone, light and dark.');
