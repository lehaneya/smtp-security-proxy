import type { Page, Route } from '@playwright/test';

/**
 * In-browser stand-ins for the OIDC provider and management-api, installed with page.route.
 * The API side keeps state (policy versions, quarantine) so a test can check what was sent.
 */

export const IDP = 'https://idp.test';
export const CLIENT_ID = 'portal-e2e';

export const POLICY_V1 = `# Acme's policy — the mail team owns this file
customerId: acme_corp

scanning:
  clamav:
    enabled: true   # never turn this off
    timeout: PT10S

rules:
  # Malware is always rejected
  - name: block-malware
    condition: MALWARE_FOUND
    action: REJECT
    rejectCode: 550

relay:
  upstreamHost: mx.acme.example   # Exchange Online
  upstreamPort: 25
`;

export interface Login { role: 'CUSTOMER' | 'OPERATOR'; customerId?: string; username: string }

export interface Fake {
  policy: { text: string; etag: string; version: number; type: string };
  applied: number;
  puts: { body: string; ifMatch: string | null; type: string }[];
  bulk: { kind: string; ids: string[] }[];
  messages: { id: string; status: string; receivedAt: string; sender: string; recipients: string; subject: string; matchedRule: string; sizeBytes: number; expiresAt: string }[];
  requests: { method: string; path: string; auth: string | null; apiKey: string | null }[];
}

const b64url = (s: string) => Buffer.from(s).toString('base64url');
const jwt = (claims: object) => `${b64url(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${b64url(JSON.stringify(claims))}.`;

const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': '*', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' };

export async function installFakes(page: Page, login: Login): Promise<Fake> {
  const fake: Fake = {
    policy: { text: POLICY_V1, etag: '"v1"', version: 1, type: 'application/yaml' },
    applied: 1,
    puts: [],
    bulk: [],
    messages: Array.from({ length: 60 }, (_, i) => ({
      id: `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`,
      status: 'HELD',
      receivedAt: new Date(Date.UTC(2026, 11, 1, 12, 0, 60 - i)).toISOString(),
      sender: `sender${i}@example.net`,
      recipients: 'finance@acme.example',
      subject: i === 0 ? '=?UTF-8?B?UmVjaG51bmcgZsO8ciBNYWk=?=' : `Invoice ${i}`,
      matchedRule: 'quarantine-pii',
      sizeBytes: 2048 + i,
      expiresAt: '2026-12-31T00:00:00Z',
    })),
    requests: [],
  };

  // ---- runtime config: sign-in against the fake IdP, same-origin API ----
  await page.route('**/config.json', (r) =>
    r.fulfill({ json: { apiBaseUrl: '', brandName: 'AL Security', oidc: { authority: IDP, clientId: CLIENT_ID } } }));

  // ---- the identity provider ----
  await page.route(`${IDP}/**`, async (route: Route) => {
    const url = new URL(route.request().url());
    if (route.request().method() === 'OPTIONS') return route.fulfill({ status: 204, headers: cors });
    if (url.pathname === '/.well-known/openid-configuration') {
      return route.fulfill({
        headers: cors,
        json: {
          issuer: IDP,
          authorization_endpoint: `${IDP}/authorize`,
          token_endpoint: `${IDP}/token`,
          jwks_uri: `${IDP}/jwks`,
          end_session_endpoint: `${IDP}/logout`,
          response_types_supported: ['code'],
          code_challenge_methods_supported: ['S256'],
        },
      });
    }
    if (url.pathname === '/authorize') {
      // Signs in at once and sends the browser back with a code carrying the nonce.
      const p = url.searchParams;
      expectEqual(p.get('code_challenge_method'), 'S256', 'PKCE');
      expectEqual(p.get('client_id'), CLIENT_ID, 'client_id');
      const back = new URL(p.get('redirect_uri')!);
      back.searchParams.set('code', `c.${b64url(p.get('nonce') ?? '')}`);
      back.searchParams.set('state', p.get('state')!);
      return route.fulfill({ status: 302, headers: { Location: back.toString() } });
    }
    if (url.pathname === '/token') {
      const form = new URLSearchParams(route.request().postData() ?? '');
      expectEqual(form.get('grant_type'), 'authorization_code', 'grant_type');
      if (!form.get('code_verifier')) throw new Error('no PKCE code_verifier');
      const nonce = Buffer.from((form.get('code') ?? '').slice(2), 'base64url').toString();
      const now = Math.floor(Date.now() / 1000);
      return route.fulfill({
        headers: cors,
        json: {
          access_token: `token-${login.username}`,
          token_type: 'Bearer',
          expires_in: 3600,
          id_token: jwt({ iss: IDP, aud: CLIENT_ID, sub: login.username, email: login.username, iat: now, exp: now + 3600, ...(nonce ? { nonce } : {}) }),
        },
      });
    }
    return route.fulfill({ status: 404, headers: cors });
  });

  // ---- management-api ----
  const api = async (route: Route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();
    const auth = req.headers()['authorization'] ?? null;
    fake.requests.push({ method, path, auth, apiKey: req.headers()['x-api-key'] ?? null });
    if (auth !== `Bearer token-${login.username}`) return route.fulfill({ status: 401 });

    const page = (all: unknown[], q: URLSearchParams) => {
      const size = Math.min(100, Number(q.get('size') ?? 25));
      const n = Number(q.get('page') ?? 0);
      return { content: all.slice(n * size, n * size + size), page: { size, number: n, totalElements: all.length, totalPages: Math.ceil(all.length / size) } };
    };

    if (path === '/api/v1/me') return route.fulfill({ json: { role: login.role, customerId: login.customerId ?? null, username: login.username } });
    if (login.role === 'CUSTOMER' && (path.startsWith('/admin/') || (path.includes('/acme_corp') === false && path !== '/api/v1/schemas/customer-policy'))) {
      return route.fulfill({ status: 403, json: { status: 403, title: 'Forbidden' } });
    }
    if (path === '/api/v1/customers/acme_corp') {
      return route.fulfill({ json: { customerId: 'acme_corp', displayName: 'Acme Corp', contactEmail: 'it@acme.example', createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z' } });
    }
    if (path === '/api/v1/policies/acme_corp' && method === 'GET') {
      return route.fulfill({ body: fake.policy.text, headers: { 'Content-Type': fake.policy.type, ETag: fake.policy.etag, 'X-Policy-Version': String(fake.policy.version) } });
    }
    if (path === '/api/v1/policies/acme_corp/validate') return route.fulfill({ body: 'OK', contentType: 'text/plain' });
    if (path === '/api/v1/policies/acme_corp' && method === 'PUT') {
      const ifMatch = req.headers()['if-match'] ?? null;
      fake.puts.push({ body: req.postData() ?? '', ifMatch, type: req.headers()['content-type'] ?? '' });
      if (ifMatch !== fake.policy.etag) return route.fulfill({ status: 412, contentType: 'application/problem+json', body: JSON.stringify({ status: 412, title: 'Precondition Failed' }), headers: { ETag: fake.policy.etag } });
      const version = fake.policy.version + 1;
      fake.policy = { text: req.postData() ?? '', etag: `"v${version}"`, version, type: req.headers()['content-type'] ?? 'application/yaml' };
      return route.fulfill({ body: 'OK', headers: { ETag: fake.policy.etag, 'X-Policy-Version': String(version) } });
    }
    if (path === '/api/v1/policies/acme_corp/status') {
      const s = fake.applied === fake.policy.version ? 'UP_TO_DATE' : 'PENDING';
      return route.fulfill({ json: { customerId: 'acme_corp', state: s, currentVersion: fake.policy.version, currentEtag: fake.policy.etag, appliedVersion: fake.applied, lastPolledAt: new Date().toISOString() } });
    }
    if (path === '/api/v1/policies/acme_corp/versions') {
      const all = Array.from({ length: fake.policy.version }, (_, i) => ({ version: fake.policy.version - i, etag: `"v${fake.policy.version - i}"`, contentType: 'application/yaml', createdAt: '2026-12-01T00:00:00Z', actor: login.username }));
      return route.fulfill({ json: page(all, url.searchParams) });
    }
    if (path === '/api/v1/schemas/customer-policy') {
      return route.fulfill({ contentType: 'application/schema+json', body: JSON.stringify({ type: 'object', required: ['customerId'], properties: { customerId: { type: 'string' }, relay: { type: 'object' }, rules: { type: 'array' }, scanning: { type: 'object' } } }) });
    }
    if (path === '/api/v1/quarantine/acme_corp' && method === 'GET') {
      const status = url.searchParams.get('status') ?? 'HELD';
      return route.fulfill({ json: page(fake.messages.filter((m) => m.status === status), url.searchParams) });
    }
    const one = /^\/api\/v1\/quarantine\/acme_corp\/([0-9a-f-]{36})(\/headers)?$/.exec(path);
    if (one && method === 'GET') {
      const m = fake.messages.find((x) => x.id === one[1]);
      if (!m) return route.fulfill({ status: 404 });
      if (one[2]) return route.fulfill({ json: { id: m.id, truncated: false, headers: [{ name: 'From', value: m.sender }, { name: 'Subject', value: m.subject }, { name: 'X-Spam', value: 'no' }] } });
      return route.fulfill({ json: m });
    }
    const bulk = /^\/api\/v1\/quarantine\/acme_corp\/(release|delete)$/.exec(path);
    if (bulk && method === 'POST') {
      const ids: string[] = JSON.parse(req.postData() ?? '{}').ids ?? [];
      fake.bulk.push({ kind: bulk[1], ids });
      const results = ids.map((id) => {
        const m = fake.messages.find((x) => x.id === id);
        if (!m || m.status !== 'HELD') return { id, result: m ? 'NOT_HELD' : 'NOT_FOUND', status: m ? 409 : 404 };
        m.status = bulk[1] === 'release' ? 'RELEASED' : 'DELETED';
        return { id, result: m.status, status: 200 };
      });
      return route.fulfill({ json: { results } });
    }
    if (path === '/api/v1/customers/acme_corp/audit' || path === '/admin/v1/audit') {
      return route.fulfill({ json: page([{ id: 1, occurredAt: '2026-12-01T10:00:00Z', customerId: 'acme_corp', actor: `user:${login.username}`, action: 'POLICY_UPDATE', target: null, details: { version: 2 } }], url.searchParams) });
    }
    if (path === '/api/v1/customers/acme_corp/smtp-users') {
      return route.fulfill({ json: page([{ username: 'scanner@acme.example', createdAt: '2026-11-01T00:00:00Z', updatedAt: '2026-11-01T00:00:00Z' }], url.searchParams) });
    }
    if (path === '/admin/v1/tenants') {
      return route.fulfill({ json: page([{ customerId: 'acme_corp', displayName: 'Acme Corp', contactEmail: 'it@acme.example', createdAt: '2026-01-01T00:00:00Z', deployment: { status: 'READY', hostname: 'mail.acme.example', smtpPort: 2500, submissionPort: 2501, attempt: 1, requestedBy: 'operator:bob', updatedAt: '2026-01-01T00:00:00Z', hasMessage: false }, policy: { state: 'UP_TO_DATE', currentVersion: 1, appliedVersion: 1 } }], url.searchParams) });
    }
    return route.fulfill({ status: 404, json: { status: 404, title: 'Not Found', detail: `${method} ${path} has no fake` } });
  };
  await page.route(/\/(api|admin)\//, api);
  return fake;
}

function expectEqual(a: unknown, b: unknown, what: string) {
  if (a !== b) throw new Error(`fake IdP: ${what} was ${String(a)}, expected ${String(b)}`);
}
