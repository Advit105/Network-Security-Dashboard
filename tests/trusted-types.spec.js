// Spike: enforce Trusted Types on app.html (Firebase hosts blocked by the
// shared fixture) and record every violation while the main renders run.
const { test, expect, PAGES, go } = require('./fixtures');

const TT = "; require-trusted-types-for 'script'; trusted-types sentinelx-html";

test('no Trusted Types violations with TT enforced', async ({ page, context, problems }) => {
  await context.route(/\/app\.html(\?|#|$)/, async (route) => {
    const res = await route.fetch();
    const body = (await res.text()).replace(/(http-equiv="Content-Security-Policy"\s+content="[^"]*)"/, `$1${TT}"`);
    expect(body).toContain(TT);
    await route.fulfill({ response: res, body });
  });
  const violations = [];
  await page.exposeFunction('__ttReport', (v) => violations.push(v));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => window.__ttReport({
      directive: e.violatedDirective, blocked: e.blockedURI, source: `${e.sourceFile}:${e.lineNumber}:${e.columnNumber}`, sample: e.sample,
    }));
  });

  await page.goto('/app.html');
  await expect(page.locator('#page-dashboard')).toHaveClass(/\bactive\b/);
  expect(await page.evaluate(() => typeof trustedTypes !== 'undefined')).toBe(true);
  for (const p of PAGES) await go(page, p);

  await go(page, 'ips');
  await page.locator('#ip-input').fill('8.8.8.8');
  await page.locator('#lookup-btn').click();
  await expect(page.locator('#ip-result-panel')).toContainText('8.8.8.8');

  await go(page, 'intel');
  await page.locator('#intel-input').fill('8.8.8.8');
  await page.locator('#intel-run-btn').click();
  await expect(page.locator('#intel-results')).toContainText('AS15169');

  await go(page, 'ioc');
  await page.locator('#ioc-sample-btn').click();
  await page.locator('#ioc-extract-btn').click();
  await expect(page.locator('#ioc-results')).not.toBeEmpty();

  await go(page, 'headers');
  await page.locator('#hdr-sample-btn').click();
  await page.locator('#hdr-analyze-btn').click();
  await expect(page.locator('#hdr-hops')).not.toBeEmpty();

  await go(page, 'logs');
  await page.locator('#load-sample-btn').click();
  await page.locator('#analyze-btn').click();
  await expect(page.locator('#log-actors-tbody')).not.toBeEmpty();

  await go(page, 'cve');
  await expect(page.locator('#cve-feed-list')).toContainText('CVE-2026-0001');

  await go(page, 'whois');
  await page.locator('#whois-input').fill('example.com');
  await page.locator('#whois-lookup-btn').click();
  await expect(page.locator('#whois-registrar')).toContainText('Example Registrar');

  await go(page, 'blocklist');
  await page.locator('#block-ip-input').fill('203.0.113.77');
  await page.locator('#block-reason-input').fill('tt spike');
  await page.locator('#add-block-btn').click();
  await expect(page.locator('#blocklist-tbody')).toContainText('203.0.113.77');

  for (const v of violations) console.log(`TT violation: ${v.directive} blocked=${v.blocked} at ${v.source} sample=${v.sample}`);
  expect(violations).toEqual([]);

  // Prove enforcement was live: a raw string into innerHTML must throw.
  const threw = await page.evaluate(() => { try { document.createElement('div').innerHTML = '<b>x</b>'; return false; } catch (e) { return e instanceof TypeError; } });
  expect(threw).toBe(true);
  problems.consoleErrors = problems.consoleErrors.filter((m) => !/requires 'TrustedHTML' assignment/.test(m));   // the probe's own report
});
