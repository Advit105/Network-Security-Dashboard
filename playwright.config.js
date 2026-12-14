// @ts-check
const { defineConfig } = require('@playwright/test');

module.exports = defineConfig({
  testDir: 'tests',
  workers: 2,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  webServer: {
    command: 'python3 serve.py 8741',
    url: 'http://localhost:8741/app.html',
    reuseExistingServer: !process.env.CI,
  },
  use: {
    baseURL: 'http://localhost:8741',
    // Each spec gets a fresh profile; the service-worker spec opts back in.
    serviceWorkers: 'block',
    trace: 'retain-on-failure',
  },
  projects: [
    {
      name: 'chromium',
      // Local runs use the installed Google Chrome (no download); CI uses Playwright's bundled Chromium.
      use: { browserName: 'chromium', channel: process.env.CI ? undefined : 'chrome' },
    },
  ],
});
