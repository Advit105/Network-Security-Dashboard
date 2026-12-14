const AxeBuilder = require('@axe-core/playwright').default;
const { test, expect, PAGES } = require('./fixtures');

// Known serious/critical findings that need app changes (the tests can't fix
// them). rule id -> where it occurs: 'page', 'page:theme', '*' (every page) or
// '*:theme'. Every entry is an open issue; delete it once the app is fixed.
const ALLOW = {};

const allowed = (rule, page, theme) => {
  const where = ALLOW[rule] || [];
  return ['*', page, `*:${theme}`, `${page}:${theme}`].some((w) => where.includes(w));
};

for (const theme of ['dark', 'light']) {
  test.describe(`${theme} theme`, () => {
    test.beforeEach(async ({ page }) => {
      await page.addInitScript((t) => localStorage.setItem('nsd_theme', t), theme);
    });
    for (const name of PAGES) {
      test(`axe: ${name}`, async ({ page }) => {
        await page.emulateMedia({ reducedMotion: 'reduce' });   // no view-transition / reveal animations mid-scan
        await page.goto(`/app.html#${name}`);
        await expect(page.locator(`#page-${name}`)).toHaveClass(/\bactive\b/);
        const { violations } = await new AxeBuilder({ page }).analyze();
        const bad = violations
          .filter((v) => v.impact === 'critical' || v.impact === 'serious')
          .filter((v) => !allowed(v.id, name, theme))
          .map((v) => `${v.id} (${v.impact}): ${v.nodes.slice(0, 5).map((n) => n.target.join(' ')).join(' | ')}`);
        if (process.env.AXE_DUMP) for (const v of violations.filter((v) => ['critical', 'serious'].includes(v.impact))) for (const n of v.nodes) console.log(`AXE ${theme} ${name} ${v.id} ${n.target.join(' ')} :: ${n.any.map((a) => a.message).join('; ').slice(0, 160)}`);
        expect(bad).toEqual([]);
      });
    }
  });
}
