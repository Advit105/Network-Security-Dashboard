const { test, expect } = require('./fixtures');

test.use({ serviceWorkers: 'allow' });

const controlled = (page) => page.evaluate(() => !!navigator.serviceWorker.controller);

test('service worker registers, controls, is network-first and serves offline', async ({ page, context }) => {
  await page.goto('/app.html');
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.reload();
  await expect.poll(() => controlled(page)).toBe(true);

  // Network-first: a changed app.html on the server reaches the controlled page.
  let marker = 'sw-marker-1';
  await context.route(/\/app\.html(\?|$)/, async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, body: (await res.text()).replace('</body>', `<!-- ${marker} --></body>`) });
  });
  await page.reload();
  await expect.poll(() => controlled(page)).toBe(true);
  await expect.poll(() => page.content()).toContain('sw-marker-1');
  marker = 'sw-marker-2';
  await page.reload();
  await expect.poll(() => page.content()).toContain('sw-marker-2');

  // Offline: the reload comes from the SW cache (the last good copy).
  await context.setOffline(true);
  await page.reload();
  await expect(page.locator('#page-dashboard')).toHaveClass(/\bactive\b/);
  expect(await page.content()).toContain('sw-marker-2');
  await context.setOffline(false);
});
