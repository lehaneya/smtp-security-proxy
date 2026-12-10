import { defineConfig, devices } from '@playwright/test';

/**
 * Browser tests of the built portal (dist/, served by `vite preview` with its SPA fallback).
 * The identity provider and management-api are stand-ins (e2e/fakes.ts), so these run anywhere,
 * including CI, without a cluster. They cover sign-in, the policy form keeping YAML comments,
 * the raw Monaco tab, quarantine paging and bulk release, deep links, and an axe check on every
 * screen.
 */
export default defineConfig({
  testDir: 'e2e',
  timeout: 60_000,
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: 'http://127.0.0.1:4173',
    trace: 'retain-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: {
    command: 'npx vite preview --host 127.0.0.1 --port 4173 --strictPort',
    url: 'http://127.0.0.1:4173/index.html',
    reuseExistingServer: !process.env.CI,
  },
});
