import { defineConfig, devices } from '@playwright/test';

/**
 * Browser tests against the real stack on kind (deploy/kind/portal-e2e.sh sets it up and runs
 * this). The built portal is served by `vite preview`, which proxies /api and /admin to the
 * port-forwarded management-api, the same single-origin layout as lean. Sign-in goes to the
 * mock OpenID provider in the cluster. Only config.json is replaced; nothing else is faked.
 */
export default defineConfig({
  testDir: 'e2e-kind',
  timeout: 180_000,
  workers: 1,
  reporter: 'list',
  use: { baseURL: 'http://localhost:4173', trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: {
    command: 'npx vite preview --host localhost --port 4173 --strictPort',
    url: 'http://localhost:4173/index.html',
    reuseExistingServer: false,
    env: { PORTAL_API_PROXY: process.env.MGMT_URL ?? 'http://127.0.0.1:18080' },
  },
});
