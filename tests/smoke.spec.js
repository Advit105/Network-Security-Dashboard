const { test, expect, PAGES } = require('./fixtures');

test.describe('deep links', () => {
  for (const name of PAGES) {
    test(`app.html#${name}`, async ({ page }) => {
      await page.goto(`/app.html#${name}`);
      await expect(page.locator('.page.active')).toHaveAttribute('id', `page-${name}`);
      await expect(page.locator('.page.active')).toHaveCount(1);
      const title = (await page.locator('#page-title').textContent()).trim();
      expect(title.length).toBeGreaterThan(0);
      await expect(page).toHaveTitle(new RegExp(title.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')));
      await expect(page.locator(`.nav-item[data-page="${name}"]`)).toHaveAttribute('aria-current', 'page');
      await expect(page.locator('.nav-item[aria-current="page"]')).toHaveCount(1);
    });
  }
});

test('Back/Forward walk keeps page, heading and hash in sync', async ({ page }) => {
  await page.goto('/app.html');
  await expect(page.locator('#page-dashboard')).toHaveClass(/\bactive\b/);
  const walk = ['intel', 'logs', 'ips', 'dns', 'cve'];
  for (const p of walk) await page.locator(`.nav-item[data-page="${p}"]`).click();   // no waits: quick clicks
  const agree = async (name) => {
    await expect(page.locator(`#page-${name}`)).toHaveClass(/\bactive\b/);
    await expect(page.locator('.page.active')).toHaveCount(1);
    await expect.poll(() => page.evaluate(() => location.hash)).toBe(`#${name}`);
    await expect(page.locator(`.nav-item[data-page="${name}"]`)).toHaveAttribute('aria-current', 'page');
    await expect.poll(async () => (await page.locator('#page-title').textContent()).trim())
      .toBe((await page.title()).split(' · ')[0]);
  };
  await agree('cve');
  await page.goBack(); await agree('dns');
  await page.goBack(); await agree('ips');
  await page.goForward(); await agree('dns');
});

test('index.html loads cleanly and links into the console', async ({ page }) => {
  await page.goto('/index.html');
  // The "enter the console" control is a button (#enter-btn) that routes to app.html.
  const link = page.locator('#enter-btn');
  await expect(link).toBeVisible();
  await link.click();
  await expect(page).toHaveURL(/app\.html/);
  await expect(page.locator('.page.active')).toHaveCount(1);
});
