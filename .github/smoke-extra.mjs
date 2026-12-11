// Extra smoke checks for Latchkey.
//  - 2FA: the Self-test tab must pass every RFC vector, and the page must not
//    request anything from another origin apart from the shared stylesheet on
//    adrianlam.com (and the app switcher's list, a frame, only when opened).
//  - Paste: with the real Worker (src/worker.js) answering /api/paste over a
//    SQLite stand-in for D1, a paste is created and opened again from its
//    link, and a burn-after-reading paste with a password asks before opening
//    and takes a second try after a wrong password. The decrypted text must
//    land as text, never as HTML.
//  - Both: the Latchkey icon + name links home, the app switcher sits in the
//    top-right corner, the header switch
//    leads to the other tool, and ?solo hides the header and the switcher.
import worker from '../src/worker.js';
import { fakeD1 } from '../tests/fake-d1.mjs';

async function pasteApi(page) {
  const env = { DB: fakeD1() };
  await page.route('**/api/paste**', async (route) => {
    const r = route.request();
    const res = await worker.fetch(new Request(r.url(), { method: r.method(), headers: r.headers(), body: r.postData() ?? undefined }), env);
    await route.fulfill({ status: res.status, headers: Object.fromEntries(res.headers), body: await res.text() });
  });
}

async function pasteFlow(page, fail) {
  await pasteApi(page);
  const base = page.url().split(/[?#]/)[0];
  const text = 'smoke <b>test</b> 🐶\nsecond line';
  await page.fill('#text', text);
  await page.click('#create');
  await page.locator('#view-done').waitFor({ timeout: 10000 }).catch(() => {});
  const link = await page.inputValue('#link');
  if (!/#[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/.test(link)) { fail(`paste: no link made (${await page.textContent('#new-status')})`); return; }
  await page.goto(base);
  await page.goto(link);
  await page.locator('#result').waitFor({ timeout: 10000 }).catch(() => {});
  if ((await page.textContent('#out')) !== text) fail('paste: opened text does not match');
  if (await page.locator('#out b').count()) fail('paste: text was put on the page as HTML');

  await page.goto(base);
  await page.fill('#text', 'burn me');
  await page.fill('#password', 'pw-right');
  await page.check('#burn');
  await page.click('#create');
  await page.locator('#view-done').waitFor({ timeout: 15000 }).catch(() => {});
  const burnLink = await page.inputValue('#link');
  await page.goto(base);
  await page.goto(burnLink);
  await page.locator('#open-form').waitFor({ timeout: 10000 }).catch(() => {});
  if (!/delete/i.test(await page.textContent('#open'))) fail('paste: burn paste did not ask before opening');
  await page.fill('#open-password', 'pw-wrong');
  await page.click('#open');
  await page.waitForFunction(() => /Wrong password/.test(document.getElementById('open-status').textContent), null, { timeout: 15000 }).catch(() => fail('paste: wrong password not reported'));
  await page.fill('#open-password', 'pw-right');
  await page.click('#open');
  await page.locator('#result').waitFor({ timeout: 15000 }).catch(() => {});
  if ((await page.textContent('#out')) !== 'burn me') fail('paste: burn paste did not open after a retry');
  if (page.url().includes('#')) fail('paste: key left in the address bar after burning');
  await page.unroute('**/api/paste**');
  await page.goto(base, { waitUntil: 'networkidle' });
}

// The page-view beacon (mini-stats, path only) is off on localhost, but allowed.
const SHARED = ['https://adrianlam.com/shared/1/mini.css', 'https://adrianlam.com/apps/', 'https://adrianlam.com/a/e'];
export default async function (page, { name, colorScheme, pagePath, fail }) {
  const icon = page.locator('.lk-brand img.mini-brand-icon');
  if (!(await icon.isVisible())) fail('the Latchkey icon is not shown beside the name');
  else if (!(await icon.evaluate((img) => img.complete && img.naturalWidth > 0))) fail('the Latchkey icon did not load');
  if (!(await page.locator('.lk-brand a').evaluate((a) => a.href.endsWith('/passwords/')))) fail('the Latchkey icon + name should link to the Latchkey home page');
  // The switcher sits 8px from the right edge, on the Latchkey icon's centre
  // line (--app-icon-mid in latchkey.*.css; December 2026 shared style).
  const apps = await page.locator('.mini-apps > summary').boundingBox();
  const mark = await icon.boundingBox();
  const mid = (b) => b.y + b.height / 2;
  if (!apps || !mark || Math.abs(mid(apps) - mid(mark)) > 2 || Math.round(page.viewportSize().width - apps.x - apps.width) !== 8) {
    fail(`app switcher is not top-right on the icon's centre line (switcher ${JSON.stringify(apps)}, icon ${JSON.stringify(mark)})`);
  }
  if (name !== 'desktop' || colorScheme !== 'light') return;
  const origin = new URL(page.url()).origin;
  const foreign = [];
  const own = (u) => u.startsWith(origin) || u.startsWith('data:') || u.startsWith('blob:') || SHARED.includes(u);
  page.on('request', (r) => { if (!own(r.url())) foreign.push(r.url()); });

  if (pagePath === '2fa/') {
    await page.click('#tab-test');
    await page.waitForFunction(() => !/Running/.test(document.getElementById('test-summary').textContent));
    const text = await page.textContent('#test-summary');
    if (!text.startsWith('✓')) fail(`self-test: ${text}`);
    await page.click('#tab-code');
    await page.click('#try-demo');
    if (!/\d/.test(await page.textContent('#code'))) fail('demo key did not show a code');
    foreign.push(...await page.evaluate((o) => performance.getEntriesByType('resource').map((e) => e.name), origin).then((all) => all.filter((u) => !own(u))));
    if (foreign.length) fail(`2FA page contacted another origin: ${foreign.join(', ')}`);
  }

  if (pagePath === 'paste/') {
    await pasteFlow(page, fail);
    foreign.push(...await page.evaluate(() => performance.getEntriesByType('resource').map((e) => e.name)).then((all) => all.filter((u) => !own(u))));
    if (foreign.length) fail(`Paste page contacted another origin: ${foreign.join(', ')}`);
    await page.goto(page.url().split(/[?#]/)[0] + '?solo', { waitUntil: 'networkidle' });
    for (const sel of ['.mini-apps', '.lk-switch', '.lk-brand']) {
      if (await page.locator(sel).first().isVisible()) fail(`?solo: ${sel} should be hidden`);
    }
    if (!(await page.locator('#view-new').isVisible())) fail('?solo: the new paste form is not showing');
    await page.goto(page.url().split(/[?#]/)[0], { waitUntil: 'networkidle' });
  } else {
  // ?solo shows just the tool; with a #tab, just that tab.
  const tab = pagePath === '2fa/' ? 'scan' : 'check';
  const view = pagePath === '2fa/' ? '#view-scan' : '#panel-check';
  await page.goto(page.url().split(/[?#]/)[0] + '?solo#' + tab, { waitUntil: 'networkidle' });
  for (const sel of ['.mini-bar', '.mini-apps', '.lk-switch', '.lk-brand', '[role="tablist"]']) {
    if (await page.locator(sel).first().isVisible()) fail(`?solo: ${sel} should be hidden`);
  }
  if (!(await page.locator(view).isVisible())) fail(`?solo#${tab}: ${view} is not showing`);
  await page.goto(page.url().split(/[?#]/)[0] + '?solo', { waitUntil: 'networkidle' });
  if (!(await page.locator('[role="tablist"]').isVisible())) fail('?solo without a tab should keep the tab bar');
  if (await page.locator('.mini-bar').isVisible()) fail('?solo: site bar should be hidden');
  await page.goto(page.url().split(/[?#]/)[0], { waitUntil: 'networkidle' });
  }

  // S moves on: Passwords -> 2FA -> Paste -> Passwords.
  const other = { 'passwords/': '2fa/', '2fa/': 'paste/', 'paste/': 'passwords/' }[pagePath];
  await page.keyboard.press('Escape');
  await page.evaluate(() => document.activeElement && document.activeElement.blur && document.activeElement.blur());
  await page.keyboard.press('s');
  await page.waitForURL(`**/${other}`, { timeout: 5000 }).catch(() => fail(`S did not switch to ${other}`));
}
