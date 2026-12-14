const { test, expect } = require('./fixtures');

test('exportAll produces a v1 sentinelx-backup document', async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem('seeded')) return;
    sessionStorage.setItem('seeded', '1');
    localStorage.setItem('sentinelx_blocklist', JSON.stringify([{ id: 'b1', ip: '203.0.113.7', reason: 'scanner', severity: 'warn', added: '2026-12-01T00:00:00.000Z' }]));
    localStorage.setItem('sentinelx_cases', JSON.stringify([{ id: 'local-1', name: 'Case A', notes: 'n', items: [], created: '2026-12-01T00:00:00.000Z' }]));
    localStorage.setItem('sentinelx_intel_history', JSON.stringify([{ type: 'ip', value: '8.8.8.8', ts: 1764547200000 }]));
    localStorage.setItem('nsd_theme', 'light');
    localStorage.setItem('sentinelx_ai_key', 'sk-test-not-exported');
  });
  await page.goto('/app.html#settings');
  await expect.poll(() => page.evaluate(() => typeof window.SentinelBackup?.exportAll)).toBe('function');
  const doc = await page.evaluate(async () => {
    let captured;
    window.SentinelDownload = (name, text, type) => { captured = { name, text, type }; };
    await window.SentinelBackup.exportAll();
    return { ...captured, parsed: JSON.parse(captured.text) };
  });
  expect(doc.name).toMatch(/^sentinelx-backup-\d{4}-\d{2}-\d{2}\.json$/);
  expect(doc.type).toBe('application/json');
  const d = doc.parsed;
  expect(d).toMatchObject({ format: 'sentinelx-backup', version: 1 });
  expect(Object.keys(d).sort()).toEqual(['data', 'exported_at', 'format', 'meta', 'version']);
  expect(Object.keys(d.data).sort()).toEqual(['blocklist', 'cases', 'intel_history', 'settings']);
  expect(Number.isNaN(Date.parse(d.exported_at))).toBe(false);
  expect(d.data.blocklist).toEqual([{ id: 'b1', ip: '203.0.113.7', reason: 'scanner', severity: 'warn', added: '2026-12-01T00:00:00.000Z' }]);
  expect(d.data.cases[0]).toMatchObject({ id: 'local-1', name: 'Case A' });
  expect(d.data.intel_history).toEqual([{ type: 'ip', value: '8.8.8.8', ts: 1764547200000 }]);
  expect(d.data.settings).toEqual({ theme: 'light' });
  expect(doc.text).not.toContain('sk-test-not-exported');
});

test('importFile sanitises a hostile backup', async ({ page }) => {
  const big = 'A'.repeat(100 * 1024);
  const xss = '<img src=x onerror="window.__xss=1">';
  const hostile = `{
    "format": "sentinelx-backup", "version": 1, "exported_at": "2026-12-01T00:00:00Z",
    "__proto__": { "polluted": "yes" },
    "constructor": { "prototype": { "polluted": "yes" } },
    "data": {
      "__proto__": { "polluted": "yes" },
      "blocklist": [
        { "ip": "999.1.1.1", "reason": "bad ip" },
        { "ip": "not-an-ip", "reason": "bad ip" },
        { "ip": "<script>window.__xss=1</script>", "reason": "x" },
        { "ip": "203.0.113.50", "reason": ${JSON.stringify(xss + big)}, "severity": "danger\\" onmouseover=\\"window.__xss=1", "__proto__": { "polluted": "yes" }, "id": "../../etc" },
        { "ip": "203.0.113.51", "constructor": { "prototype": { "polluted": "yes" } } }
      ],
      "cases": [
        { "id": "x\\"><svg onload=window.__xss=1>", "name": ${JSON.stringify(xss)}, "notes": ${JSON.stringify(big)}, "items": [{ "value": ${JSON.stringify(big)} }, "junk", null], "__proto__": { "polluted": "yes" } },
        "not an object", null
      ],
      "intel_history": [ { "type": ${JSON.stringify(big)}, "value": ${JSON.stringify(xss)}, "ts": "not a date" }, 42 ],
      "settings": { "theme": "<script>" }
    }
  }`;
  await page.goto('/app.html#settings');
  await expect.poll(() => page.evaluate(() => typeof window.SentinelBackup?.importFile)).toBe('function');
  page.on('dialog', (d) => d.accept());
  const reload = page.waitForEvent('load');
  await page.evaluate((text) => {
    window.SentinelBackup.importFile(new File([text], 'evil.json', { type: 'application/json' }));
  }, hostile);
  await reload;
  await expect(page.locator('.page.active')).toHaveCount(1);

  const state = await page.evaluate(() => ({
    xss: window.__xss,
    polluted: ({}).polluted ?? Object.prototype.polluted,
    blocklist: JSON.parse(localStorage.getItem('sentinelx_blocklist')),
    cases: JSON.parse(localStorage.getItem('sentinelx_cases')),
    hist: JSON.parse(localStorage.getItem('sentinelx_intel_history')),
    theme: localStorage.getItem('nsd_theme'),
  }));
  expect(state.xss).toBeUndefined();
  expect(state.polluted).toBeUndefined();
  expect(state.blocklist.map((e) => e.ip).sort()).toEqual(['203.0.113.50', '203.0.113.51']);
  for (const e of state.blocklist) {
    expect(Object.keys(e).sort()).toEqual(['added', 'ip', 'reason', 'severity']);
    expect(['danger', 'warn', 'info']).toContain(e.severity);
    expect(e.reason.length).toBeLessThanOrEqual(500);
  }
  expect(state.cases).toHaveLength(1);
  const c = state.cases[0];
  expect(c.id).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(c.notes.length).toBeLessThanOrEqual(20000);
  expect(c.items).toHaveLength(1);
  expect(c.items[0].value.length).toBeLessThanOrEqual(500);
  expect(state.hist).toHaveLength(1);
  expect(state.hist[0].type.length).toBeLessThanOrEqual(32);
  expect(typeof state.hist[0].ts).toBe('number');
  expect(state.theme).toBeNull();

  // Render every page that shows imported data; nothing may execute.
  for (const p of ['dashboard', 'blocklist', 'intel', 'cases']) {
    await page.goto(`/app.html#${p}`);
    await expect(page.locator(`#page-${p}`)).toHaveClass(/\bactive\b/);
  }
  await page.locator('#page-cases [data-case]').first().click();
  expect(await page.evaluate(() => window.__xss)).toBeUndefined();
  expect(await page.evaluate(() => [...document.querySelectorAll('*')].some((el) => [...el.attributes].some((a) => /^on/i.test(a.name))))).toBe(false);
});
