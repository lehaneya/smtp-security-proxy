import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { installFakes, POLICY_V1 } from './fakes';

const CUSTOMER = { role: 'CUSTOMER' as const, customerId: 'acme_corp', username: 'alice@acme.example' };
const OPERATOR = { role: 'OPERATOR' as const, username: 'bob@al-security.example' };

/** No serious or critical WCAG 2.1 A/AA violations on what is on screen. */
async function expectAccessible(page: Page) {
  const r = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    // Fluent's focus manager (tabster) adds invisible focus sentinels marked aria-hidden; axe's
    // aria-hidden-focus flags them, a known false positive. Nothing else is excluded.
    .exclude('[data-tabster-dummy]')
    .analyze();
  const bad = r.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(bad.map((v) => `${v.id}: ${v.help} (${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join(', ')})`)).toEqual([]);
}

test('a customer signs in with PKCE, lands on their overview, and the token stays out of storage', async ({ page }) => {
  const fake = await installFakes(page, CUSTOMER);
  await page.goto('/');
  await expect(page).toHaveURL(/\/c\/acme_corp$/);
  await expect(page.getByRole('heading', { name: 'Acme Corp', level: 1 })).toBeVisible();
  await expect(page.getByText('60', { exact: true })).toBeVisible(); // held messages
  await expect(page.getByText('Up to date')).toBeVisible();
  // Customer users see no operator screens.
  await expect(page.getByRole('navigation', { name: 'Main navigation' }).getByText('Tenants')).toHaveCount(0);
  // Bearer tokens only; the access token is in memory, not in web storage.
  expect(fake.requests.every((r) => r.auth === 'Bearer token-alice@acme.example' && r.apiKey === null)).toBe(true);
  const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
  expect(stored).not.toContain('token-alice');
  await expectAccessible(page);
});

test('editing the policy in the form keeps the YAML comments and sends If-Match', async ({ page }) => {
  const fake = await installFakes(page, CUSTOMER);
  await page.goto('/c/acme_corp/policy');
  // The form's sections start collapsed; open Delivery to reach the host field.
  await page.getByRole('button', { name: /^Delivery/ }).click();
  const host = page.getByRole('textbox', { name: 'Mail server host' });
  await expect(host).toHaveValue('mx.acme.example');
  await expectAccessible(page);

  await host.fill('mx2.acme.example');
  await page.getByRole('button', { name: 'Save' }).click();
  // The toast (Fluent also copies its text into a screen-reader live region).
  await expect(page.getByText('Saved as version 2').first()).toBeVisible();

  expect(fake.puts).toHaveLength(1);
  expect(fake.puts[0].ifMatch).toBe('"v1"');
  expect(fake.puts[0].type).toBe('application/yaml');
  expect(fake.puts[0].body).toBe(POLICY_V1.replace('upstreamHost: mx.acme.example   #', 'upstreamHost: mx2.acme.example #'));

  // The proxy hasn't picked it up yet; once it has, the overview says so.
  await page.getByRole('link', { name: 'Overview' }).click();
  await expect(page.getByText('Update pending')).toBeVisible();
  fake.applied = 2;
  await page.reload();
  await expect(page.getByText('Up to date')).toBeVisible();
});

test('the raw tab loads Monaco with the stored YAML, and the format only changes on request', async ({ page }) => {
  await installFakes(page, CUSTOMER);
  await page.goto('/c/acme_corp/policy');
  await page.getByRole('tab', { name: /Raw YAML/ }).click();
  const editor = page.locator('.monaco-editor').first();
  await expect(editor).toBeVisible({ timeout: 20_000 });
  await expect(editor).toContainText("the mail team owns this file");
  await page.getByRole('button', { name: 'Convert to JSON' }).click();
  await expect(page.getByText('every comment in this policy will be lost')).toBeVisible();
  await page.getByRole('button', { name: 'Convert', exact: true }).click();
  await expect(page.getByRole('tab', { name: /Raw JSON/ })).toBeVisible();
});

test('quarantine: page through 60 messages, bulk-release a page, open a deep link', async ({ page }) => {
  const fake = await installFakes(page, CUSTOMER);
  await page.goto('/c/acme_corp/quarantine');
  await expect(page.getByText('Page 1 of 3')).toBeVisible();
  await expect(page.getByText('Rechnung für Mai')).toBeVisible(); // RFC 2047 subject decoded
  await expectAccessible(page);

  await page.getByRole('button', { name: 'Next page' }).click();
  await expect(page.getByText('Page 2 of 3')).toBeVisible();
  await expect(page).toHaveURL(/page=1/);
  await expect(page.getByText('Invoice 25', { exact: true })).toBeVisible();

  await page.getByRole('checkbox', { name: 'Select all rows on this page' }).check();
  await page.getByRole('button', { name: /^Release 25/ }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Release' }).click();
  await expect(page.getByText('25 released')).toBeVisible();
  expect(fake.bulk).toEqual([{ kind: 'release', ids: fake.messages.slice(25, 50).map((m) => m.id) }]);
  // 35 left: the second page now starts at what was message 50.
  await expect(page.getByText('Page 2 of 2')).toBeVisible();
  await expect(page.getByText('Invoice 50', { exact: true })).toBeVisible();

  // Deep link straight to a message: the SPA fallback serves it, the drawer shows its headers.
  const id = fake.messages[3].id;
  await page.goto(`/c/acme_corp/quarantine/${id}`);
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByRole('heading', { name: 'Invoice 3' })).toBeVisible();
  await expect(drawer.getByRole('table', { name: 'Message headers' })).toContainText('X-Spam');
  await expectAccessible(page);
});

test('the other customer screens pass the accessibility check', async ({ page }) => {
  await installFakes(page, CUSTOMER);
  for (const [path, heading] of [
    ['/c/acme_corp/policy/history', 'Policy history'],
    ['/c/acme_corp/domains', 'Domains & limits'],
    ['/c/acme_corp/smtp-users', 'SMTP users'],
    ['/c/acme_corp/webhook', 'Webhook'],
    ['/c/acme_corp/audit', 'Audit log'],
  ]) {
    await page.goto(path);
    await expect(page.getByRole('heading', { name: heading, level: 1 })).toBeVisible();
    await page.waitForLoadState('networkidle');
    await expectAccessible(page);
  }
});

test('an operator lands on the tenant list; a customer cannot reach it', async ({ browser }) => {
  const op = await (await browser.newContext()).newPage();
  await installFakes(op, OPERATOR);
  await op.goto('/');
  await expect(op).toHaveURL(/\/operator\/tenants$/);
  await expect(op.getByRole('gridcell', { name: 'Acme Corp' })).toBeVisible();
  await expectAccessible(op);

  const cust = await (await browser.newContext()).newPage();
  await installFakes(cust, CUSTOMER);
  await cust.goto('/operator/tenants');
  await expect(cust).toHaveURL(/\/c\/acme_corp$/);
});
