const { test, expect } = require('./fixtures');

const P1 = '<img src=x onerror="window.__xss=1">';
const P2 = '"><svg onload=window.__xss=1>';
const P3 = `${P1}${P2}<script>window.__xss=1</script>`;

test.use({
  net: {
    dnsTxt: `v=spf1 ${P1} ${P2}`,
    registrar: `Evil ${P1}${P2}`,
    nvd: {
      totalResults: 1,
      vulnerabilities: [{ cve: {
        id: 'CVE-2026-9999', published: '2026-12-01T00:00:00.000', lastModified: '2026-12-01T00:00:00.000',
        descriptions: [{ lang: 'en', value: `XSS in widget: ${P3}` }],
        metrics: { cvssMetricV31: [{ cvssData: { baseScore: 6.1, vectorString: 'CVSS:3.1/AV:N' } }] },
        references: [{ url: 'javascript:window.__xss=1', source: P2 }, { url: 'JaVaScRiPt:window.__xss=1' }],
      } }],
    },
  },
});

async function assertClean(page) {
  expect(await page.evaluate(() => window.__xss)).toBeUndefined();
  const onAttrs = await page.evaluate(() => [...document.querySelectorAll('*')]
    .flatMap((el) => [...el.attributes].filter((a) => /^on/i.test(a.name)).map((a) => `${el.tagName}[${a.name}]`)));
  expect(onAttrs).toEqual([]);
  await expect(page.locator('a[href^="javascript:" i]')).toHaveCount(0);
}

test('stored and fetched hostile strings render inert', async ({ page }) => {
  await page.addInitScript(([p1, p2, p3]) => {
    if (sessionStorage.getItem('seeded')) return;
    sessionStorage.setItem('seeded', '1');
    localStorage.setItem('sentinelx_blocklist', JSON.stringify([
      { id: 'b1', ip: '203.0.113.7', reason: p1, severity: 'danger', added: '2026-12-01T00:00:00.000Z' },
      { id: 'b2', ip: '198.51.100.9', reason: p2, severity: `danger"><svg onload=window.__xss=1>`, added: '2026-12-01T00:00:00.000Z' },
    ]));
    localStorage.setItem('sentinelx_cases', JSON.stringify([
      { id: 'local-1', name: p3, notes: p3, items: [{ value: p1, added: '2026-12-01T00:00:00.000Z' }], created: '2026-12-01T00:00:00.000Z' },
    ]));
    localStorage.setItem('sentinelx_intel_history', JSON.stringify([
      { type: p2, value: p1, ts: 1764547200000 }, { type: 'ip', value: p2, ts: 1764547100000 },
    ]));
  }, [P1, P2, P3]);

  await page.goto('/app.html');                                     // dashboard renders the blocklist
  await expect(page.locator('#page-dashboard')).toHaveClass(/\bactive\b/);
  await assertClean(page);

  await page.goto('/app.html#blocklist');
  await expect(page.locator('#page-blocklist')).toContainText(P1);   // rendered as text
  await assertClean(page);

  await page.goto('/app.html#cases');
  await page.locator('[data-case="local-1"]').click();
  await expect(page.locator('#page-cases')).toContainText(P1);
  await assertClean(page);

  await page.goto('/app.html#intel');
  await expect(page.locator('#intel-history')).toContainText('Recent');
  await assertClean(page);

  await page.goto('/app.html#cve');
  await expect(page.locator('#page-cve')).toContainText('CVE-2026-9999');
  await assertClean(page);

  await page.goto('/app.html#dns');
  await page.locator('#dns-input').fill('example.com');
  await page.locator('#dns-type').selectOption('TXT');
  await page.locator('#dns-lookup-btn').click();
  await expect(page.locator('#page-dns')).toContainText('v=spf1');
  await assertClean(page);

  await page.goto('/app.html#whois');
  await page.locator('#whois-input').fill('example.com');
  await page.locator('#whois-lookup-btn').click();
  await expect(page.locator('#page-whois')).toContainText('Evil');
  await assertClean(page);
});
