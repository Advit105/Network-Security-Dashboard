const { test, expect } = require('./fixtures');

test('IOC extraction pivots an IP into IP Lookup', async ({ page }) => {
  await page.goto('/app.html#ioc');
  await page.locator('#ioc-input').fill('Beacon to 8.8.8.8 seen at 10:00');
  await page.locator('#ioc-extract-btn').click();
  const pivot = page.locator('[data-pivot-page="ips"][data-pivot-val="8.8.8.8"]');
  await pivot.click();
  await expect(page.locator('#page-ips')).toHaveClass(/\bactive\b/);
  await expect(page.locator('#ip-input')).toHaveValue('8.8.8.8');
  await expect.poll(() => page.evaluate(() => location.hash)).toBe('#ips');
});
