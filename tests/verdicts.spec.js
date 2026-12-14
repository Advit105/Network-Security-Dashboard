const { test, expect } = require('./fixtures');

test('IOC extractor rejects file names and does not refang plain "at"', async ({ page }) => {
  await page.goto('/app.html#ioc');
  await page.locator('#ioc-input').fill('Dropped invoice.pdf.exe and setup.py, seen at 10:00, C2 evil[.]com');
  await page.locator('#ioc-extract-btn').click();
  const out = page.locator('#ioc-results');
  await expect(out).toContainText('evil.com');
  await expect(out).not.toContainText('invoice.pdf.exe');
  await expect(out).not.toContainText('setup.py');
  await expect(out).not.toContainText('seen@10');
});

test('header analyzer ignores a forged lower Authentication-Results', async ({ page }) => {
  await page.goto('/app.html#headers');
  await page.locator('#hdr-input').fill([
    'Authentication-Results: mx.victim.example; spf=pass smtp.mailfrom=bank.example; dkim=fail header.d=bank.example; dkim=pass header.d=bank.example; dmarc=pass header.from=bank.example',
    'Authentication-Results: forged.example; dkim=pass header.d=bank.example; spf=pass',
    'From: Bank <alerts@bank.example>',
    'Subject: hi',
  ].join('\n'));
  await page.locator('#hdr-analyze-btn').click();
  const flags = page.locator('#hdr-flags');
  await expect(flags).toContainText('ignored 1 lower');
  // One aligned passing signature among several is a pass, not "DKIM failed".
  await expect(flags).not.toContainText('DKIM signature failed');
});
