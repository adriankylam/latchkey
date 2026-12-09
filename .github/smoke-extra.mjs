// Extra smoke checks for Latchkey.
//  - 2FA: the Self-test tab must pass every RFC vector, and the page must not
//    request anything from another origin.
//  - Both: the header switch leads to the other tool.
export default async function (page, { name, colorScheme, pagePath, fail }) {
  if (name !== 'desktop' || colorScheme !== 'light') return;
  const origin = new URL(page.url()).origin;
  const foreign = [];
  page.on('request', (r) => { if (!r.url().startsWith(origin) && !r.url().startsWith('data:') && !r.url().startsWith('blob:')) foreign.push(r.url()); });

  if (pagePath === '2fa/') {
    await page.click('#tab-test');
    await page.waitForFunction(() => !/Running/.test(document.getElementById('test-summary').textContent));
    const text = await page.textContent('#test-summary');
    if (!text.startsWith('✓')) fail(`self-test: ${text}`);
    await page.click('#tab-code');
    await page.click('#try-demo');
    if (!/\d/.test(await page.textContent('#code'))) fail('demo key did not show a code');
    foreign.push(...await page.evaluate((o) => performance.getEntriesByType('resource').map((e) => e.name).filter((u) => !u.startsWith(o)), origin));
    if (foreign.length) fail(`2FA page contacted another origin: ${foreign.join(', ')}`);
  }

  const other = pagePath === '2fa/' ? 'passwords/' : '2fa/';
  await page.keyboard.press('Escape');
  await page.evaluate(() => document.activeElement && document.activeElement.blur && document.activeElement.blur());
  await page.keyboard.press('s');
  await page.waitForURL(`**/${other}`, { timeout: 5000 }).catch(() => fail(`S did not switch to ${other}`));
}
