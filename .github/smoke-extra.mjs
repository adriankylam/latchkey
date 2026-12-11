// Extra smoke checks for Latchkey.
//  - 2FA: the Self-test tab must pass every RFC vector, and the page must not
//    request anything from another origin apart from the shared stylesheet on
//    adrianlam.com (and the app switcher's list, a frame, only when opened).
//  - Both: the Latchkey icon + name links home, the app switcher sits in the
//    top-right corner, the header switch
//    leads to the other tool, and ?solo hides the header and the switcher.
const SHARED = ['https://adrianlam.com/shared/1/mini.css', 'https://adrianlam.com/apps/'];
export default async function (page, { name, colorScheme, pagePath, fail }) {
  const icon = page.locator('.lk-brand img.mini-brand-icon');
  if (!(await icon.isVisible())) fail('the Latchkey icon is not shown beside the name');
  else if (!(await icon.evaluate((img) => img.complete && img.naturalWidth > 0))) fail('the Latchkey icon did not load');
  if (!(await page.locator('.lk-brand a').evaluate((a) => a.href.endsWith('/passwords/')))) fail('the Latchkey icon + name should link to the Latchkey home page');
  const apps = await page.locator('.mini-apps > summary').boundingBox();
  if (!apps || Math.round(apps.y) !== 14 || Math.round(page.viewportSize().width - apps.x - apps.width) !== 8) fail(`app switcher is not in the top-right corner (${JSON.stringify(apps)})`);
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

  const other = pagePath === '2fa/' ? 'passwords/' : '2fa/';
  await page.keyboard.press('Escape');
  await page.evaluate(() => document.activeElement && document.activeElement.blur && document.activeElement.blur());
  await page.keyboard.press('s');
  await page.waitForURL(`**/${other}`, { timeout: 5000 }).catch(() => fail(`S did not switch to ${other}`));
}
