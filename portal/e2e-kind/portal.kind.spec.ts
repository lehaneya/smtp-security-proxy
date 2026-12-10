import AxeBuilder from '@axe-core/playwright';
import { expect, test, type APIRequestContext, type Page } from '@playwright/test';

/** Run by deploy/kind/portal-e2e.sh, which seeds the customer, its policy and 30 held messages. */
const CUSTOMER = process.env.CUSTOMER_ID ?? 'e2e_customer';
const MGMT = process.env.MGMT_URL ?? 'http://127.0.0.1:18080';
const METRICS = process.env.METRICS_URL ?? 'http://127.0.0.1:19080';
const MAILHOG = process.env.MAILHOG_URL ?? 'http://127.0.0.1:18025';
const OPERATOR_KEY = process.env.MGMT_KEY ?? 'mgmt-api-dev-key';
const IDP = process.env.OIDC_ISSUER ?? 'http://localhost:18090/default';

test.beforeEach(async ({ page }) => {
  await page.route('**/config.json', (r) =>
    r.fulfill({ json: { apiBaseUrl: '', brandName: 'AL Security', oidc: { authority: IDP, clientId: 'portal-e2e' } } }));
});

async function expectAccessible(page: Page) {
  const r = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .exclude('[data-tabster-dummy]').analyze();
  const bad = r.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(bad.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
}

async function proxyPolicyVersion(request: APIRequestContext): Promise<number> {
  const text = await (await request.get(`${METRICS}/actuator/prometheus`)).text();
  const m = /^smtp_policy_version(?:\{[^}]*\})?\s+([0-9.]+)/m.exec(text);
  return m ? Number(m[1]) : -1;
}

test('a customer user edits the policy in the form; comments are kept and the proxy applies it', async ({ page, request }) => {
  const before = await proxyPolicyVersion(request);
  expect(before).toBeGreaterThan(0);

  await page.goto('/');
  await expect(page).toHaveURL(new RegExp(`/c/${CUSTOMER}$`));
  await expect(page.getByText('Up to date')).toBeVisible({ timeout: 30_000 });
  await expectAccessible(page);

  await page.getByRole('link', { name: 'Policy', exact: true }).click();
  // The form's sections start collapsed; open Quarantine to reach the retention field.
  await page.getByRole('button', { name: /^Quarantine/ }).click();
  const retention = page.getByRole('spinbutton', { name: /Keep held mail for/ });
  await expect(retention).toHaveValue('30');
  await retention.fill('31');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText(`Saved as version ${before + 1}`).first()).toBeVisible();

  // What management-api stored: the edit, with the customer's comments intact.
  const stored = await (await request.get(`${MGMT}/api/v1/policies/${CUSTOMER}`, { headers: { 'X-API-Key': OPERATOR_KEY } })).text();
  expect(stored).toContain('retentionDays: 31');
  expect(stored).toContain('# Portal e2e policy: keep this comment');
  expect(stored).toContain('# held mail is kept this long');

  // The proxy polls the API and picks the new version up.
  await expect.poll(() => proxyPolicyVersion(request), { timeout: 90_000, intervals: [2_000] }).toBe(before + 1);
  await page.getByRole('link', { name: 'Overview' }).click();
  await expect(page.getByText('Up to date')).toBeVisible({ timeout: 60_000 });
});

test('a customer user pages through more than 25 held messages and bulk-releases a page', async ({ page, request }) => {
  const mailBefore = (await (await request.get(`${MAILHOG}/api/v2/messages`)).json()).total as number;
  await page.goto(`/c/${CUSTOMER}/quarantine`);
  await expect(page.getByText('Page 1 of 2')).toBeVisible();
  await expect(page.getByText('30 messages')).toBeVisible();
  await expectAccessible(page);

  await page.getByRole('button', { name: 'Next page' }).click();
  await expect(page.getByText('Page 2 of 2')).toBeVisible();
  await page.getByRole('checkbox', { name: 'Select all rows on this page' }).check();
  await page.getByRole('button', { name: /^Release 5/ }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Release' }).click();
  await expect(page.getByText('5 released')).toBeVisible({ timeout: 60_000 });
  // The emptied last page steps back to page 1 of 1.
  await expect(page.getByText('Page 1 of 1')).toBeVisible();
  await expect(page.getByText('25 messages')).toBeVisible();
  // Delivered to the relay.
  await expect.poll(async () => (await (await request.get(`${MAILHOG}/api/v2/messages`)).json()).total, { timeout: 60_000 })
    .toBe(mailBefore + 5);

  // Header drawer through a deep link, from the real quarantine-service.
  const first = page.getByRole('row').nth(1);
  await first.click();
  await expect(page.getByRole('table', { name: 'Message headers' })).toContainText('Subject');
  await expect(page).toHaveURL(new RegExp(`/c/${CUSTOMER}/quarantine/[0-9a-f-]{36}`));
  await page.reload();
  await expect(page.getByRole('table', { name: 'Message headers' })).toContainText('Subject');

  // The releases are in the audit log, under the customer user.
  await page.goto(`/c/${CUSTOMER}/audit`);
  await expect(page.getByRole('gridcell', { name: 'Quarantine release' }).first()).toBeVisible();
  await expect(page.getByRole('gridcell', { name: 'user:alice@e2e.example' }).first()).toBeVisible();
  await expectAccessible(page);
});
