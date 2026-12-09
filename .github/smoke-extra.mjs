// Extra smoke check for 2FA Toolkit: the Self-test tab must pass every RFC vector.
export default async function (page, { name, colorScheme, fail }) {
  if (name !== 'desktop' || colorScheme !== 'light') return;
  await page.click('#tab-test');
  await page.waitForFunction(() => !/Running/.test(document.getElementById('test-summary').textContent));
  const text = await page.textContent('#test-summary');
  if (!text.startsWith('✓')) fail(`self-test: ${text}`);
}
