import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { json, mockFetch, renderAt } from '../test/render';
import type { Section } from './PolicyForm';
import { PolicyWorkspace } from './PolicyWorkspace';

const STORED = `# Acme policy — keep this comment
customerId: acme_corp
rules:
  - name: block-malware   # always
    condition: MALWARE_FOUND
    action: REJECT
relay:
  upstreamHost: mx.acme.example
  upstreamPort: 25
`;

function workspace(sections: Section[] = ['relay', 'rules', 'webhook']) {
  return renderAt(
    <PolicyWorkspace customerId="acme_corp" title="Policy" sections={sections} />,
    { path: '/c/acme_corp/policy', route: '/c/:customerId/policy' },
  );
}

/** Sections start collapsed when the page shows more than two; open one by its header. */
const openSection = async (name: RegExp) => userEvent.click(await screen.findByRole('button', { name }));

const policyResponse = (text: string, etag: string, version: number, type = 'application/yaml') =>
  new Response(text, { status: 200, headers: { 'Content-Type': type, ETag: etag, 'X-Policy-Version': String(version) } });

describe('PolicyWorkspace', () => {
  it('edits a field in the form and saves with If-Match, keeping the YAML comments', async () => {
    const calls = mockFetch((c) => {
      if (c.method === 'GET' && c.url === '/api/v1/policies/acme_corp') return policyResponse(STORED, '"e1"', 4);
      if (c.method === 'POST' && c.url.endsWith('/validate')) return new Response('OK', { status: 200 });
      if (c.method === 'PUT') return new Response('OK', { status: 200, headers: { ETag: '"e2"', 'X-Policy-Version': '5' } });
      return new Response(null, { status: 404 });
    });
    workspace();
    await openSection(/^delivery/i);
    const host = await screen.findByRole('textbox', { name: /mail server host/i });
    expect(host).toHaveValue('mx.acme.example');

    await userEvent.clear(host);
    await userEvent.type(host, 'mx2.acme.example');
    expect(screen.getByText(/unsaved changes/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true));
    const put = calls.find((c) => c.method === 'PUT')!;
    expect(put.headers.get('If-Match')).toBe('"e1"');
    expect(put.headers.get('Content-Type')).toBe('application/yaml');
    expect(put.body).toBe(STORED.replace('mx.acme.example', 'mx2.acme.example'));
    // Validated first, with the same body.
    const validate = calls.find((c) => c.url.endsWith('/validate'))!;
    expect(calls.indexOf(validate)).toBeLessThan(calls.indexOf(put));
    expect(validate.body).toBe(put.body);
    expect(await screen.findByText('Saved as version 5')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText(/unsaved changes/)).not.toBeInTheDocument());
  });

  it('warns while post-quantum TLS is required but unchecked, and checks the typed host', async () => {
    const calls = mockFetch((c) => {
      if (c.method === 'GET' && c.url === '/api/v1/policies/acme_corp') return policyResponse(STORED, '"e1"', 4);
      if (c.method === 'POST' && c.url.endsWith('/relay/pqc-check')) {
        return json({ host: 'mx.acme.example', port: 25, postQuantum: false, protocol: 'TLSv1.3', namedGroup: 'x25519',
          error: 'The server completed TLS (TLSv1.3 with x25519) but not a hybrid post-quantum key exchange' });
      }
      return new Response(null, { status: 404 });
    });
    workspace();
    await openSection(/^delivery/i);
    expect(screen.queryByText('Not checked')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('switch', { name: /post-quantum/i }));
    expect(await screen.findByText('Not checked')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: /check post-quantum tls/i }));
    expect(await screen.findByText('Mail would be deferred')).toBeInTheDocument();
    expect(screen.getByText(/with x25519/)).toBeInTheDocument();
    expect(screen.queryByText('Not checked')).not.toBeInTheDocument();
    const check = calls.find((c) => c.url.endsWith('/relay/pqc-check'))!;
    expect(JSON.parse(check.body as string)).toEqual({ host: 'mx.acme.example', port: 25 });
  });

  it('explains that Microsoft 365 relays have no post-quantum key exchange yet', async () => {
    mockFetch((c) => {
      if (c.method === 'GET' && c.url === '/api/v1/policies/acme_corp') return policyResponse(STORED, '"e1"', 4);
      return new Response(null, { status: 404 });
    });
    workspace();
    await openSection(/^delivery/i);
    expect(screen.queryByText('Microsoft 365')).not.toBeInTheDocument();
    const host = await screen.findByRole('textbox', { name: /mail server host/i });
    await userEvent.clear(host);
    await userEvent.type(host, 'acme-com.mail.protection.outlook.com');
    expect(await screen.findByText('Microsoft 365')).toBeInTheDocument();
    expect(screen.getByText(/doesn't offer a post-quantum key exchange yet/)).toBeInTheDocument();
  });

  it('opens a conflict dialog with a diff on 412, and can save over theirs', async () => {
    let theirs = false;
    const calls = mockFetch((c) => {
      if (c.method === 'GET' && c.url === '/api/v1/policies/acme_corp') {
        return theirs
          ? policyResponse(STORED.replace('upstreamPort: 25', 'upstreamPort: 2525'), '"e9"', 9)
          : policyResponse(STORED, '"e1"', 4);
      }
      if (c.url.endsWith('/validate')) return new Response('OK');
      if (c.method === 'PUT' && c.headers.get('If-Match') === '"e1"') {
        theirs = true;
        return json({ status: 412, title: 'Precondition Failed', detail: 'The policy has changed' }, 412, { 'Content-Type': 'application/problem+json', ETag: '"e9"' });
      }
      if (c.method === 'PUT') return new Response('OK', { headers: { ETag: '"e10"', 'X-Policy-Version': '10' } });
      return new Response(null, { status: 404 });
    });
    workspace();
    await openSection(/^delivery/i);
    const host = await screen.findByRole('textbox', { name: /mail server host/i });
    await userEvent.clear(host);
    await userEvent.type(host, 'mine.example');
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));

    const dialog = await screen.findByRole('alertdialog', { name: /someone else changed/i });
    expect(within(dialog).getByText(/Version 9 was saved/)).toBeInTheDocument();
    const diff = within(dialog).getByLabelText(/their version compared with yours/i);
    expect(diff.textContent).toContain('-   upstreamHost: mx.acme.example');
    expect(diff.textContent).toContain('+   upstreamHost: mine.example');
    expect(diff.textContent).toContain('-   upstreamPort: 2525');

    await userEvent.click(within(dialog).getByRole('button', { name: /save mine over theirs/i }));
    await waitFor(() => expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(2));
    expect(calls.filter((c) => c.method === 'PUT')[1].headers.get('If-Match')).toBe('"e9"');
    expect(await screen.findByText('Saved as version 10')).toBeInTheDocument();
  });

  it('creates the first policy from the template with If-None-Match: *', async () => {
    const calls = mockFetch((c) => {
      if (c.method === 'GET' && c.url === '/api/v1/policies/acme_corp') return new Response(null, { status: 404 });
      if (c.method === 'GET' && c.url === '/api/v1/customers/acme_corp') return json({ customerId: 'acme_corp' });
      if (c.url.endsWith('/validate')) return new Response('OK');
      if (c.method === 'PUT') return new Response('OK', { headers: { ETag: '"n1"', 'X-Policy-Version': '1' } });
      return new Response(null, { status: 404 });
    });
    workspace();
    await userEvent.click(await screen.findByRole('button', { name: 'Create policy' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true));
    const put = calls.find((c) => c.method === 'PUT')!;
    expect(put.headers.get('If-None-Match')).toBe('*');
    expect(put.headers.get('If-Match')).toBeNull();
    expect(put.body).toMatch(/^# Policy for acme_corp/);
  });

  it('shows the API errors with their pointers and does not save', async () => {
    const calls = mockFetch((c) => {
      if (c.method === 'GET' && c.url === '/api/v1/policies/acme_corp') return policyResponse(STORED, '"e1"', 4);
      if (c.url.endsWith('/validate')) {
        return json({ status: 400, title: 'Invalid policy', detail: 'bad', errors: [{ pointer: '/relay/upstreamPort', message: 'must be at most 65535', line: 9, column: 17 }] }, 400, { 'Content-Type': 'application/problem+json' });
      }
      return new Response(null, { status: 500 });
    });
    workspace();
    await openSection(/^delivery/i);
    const port = await screen.findByRole('spinbutton', { name: /^port/i });
    await userEvent.clear(port);
    await userEvent.type(port, '99');
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('/relay/upstreamPort')).toBeInTheDocument();
    expect(screen.getByText(/must be at most 65535/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
  });

  it('never shows the webhook secret, and can replace it', async () => {
    const withHook = STORED + 'webhook:\n  url: https://hooks.acme.example/x\n  secret: very-secret-value-123\n';
    mockFetch((c) => {
      if (c.method === 'GET' && c.url === '/api/v1/policies/acme_corp') return policyResponse(withHook, '"e1"', 4);
      return new Response(null, { status: 404 });
    });
    const { container } = workspace();
    await openSection(/^webhook/i);
    expect(await screen.findByText('A secret is set.')).toBeInTheDocument();
    expect(container.innerHTML).not.toContain('very-secret-value-123');
    await userEvent.click(screen.getByRole('button', { name: 'Replace secret' }));
    await userEvent.type(screen.getByLabelText('New signing secret'), 'another-secret-0123456');
    await userEvent.click(screen.getByRole('button', { name: 'Use this secret' }));
    expect(screen.getByText(/unsaved changes/)).toBeInTheDocument();
    expect(container.innerHTML).not.toContain('another-secret-0123456');
  });

  it('starts with sections collapsed, summarised in their headers, and opens a new rule', async () => {
    mockFetch((c) => {
      if (c.method === 'GET' && c.url === '/api/v1/policies/acme_corp') return policyResponse(STORED, '"e1"', 4);
      return new Response(null, { status: 404 });
    });
    workspace();
    const delivery = await screen.findByRole('button', { name: /^delivery/i });
    expect(delivery).toHaveAttribute('aria-expanded', 'false');
    expect(delivery).toHaveTextContent('mx.acme.example:25');
    expect(screen.queryByRole('textbox', { name: /mail server host/i })).not.toBeInTheDocument();

    await openSection(/^rules/i);
    const rule1 = screen.getByRole('region', { name: 'Rule 1: block-malware' });
    const head1 = within(rule1).getByRole('button', { name: /block-malware/ });
    expect(head1).toHaveTextContent('Malware found → Reject');
    expect(head1).toHaveAttribute('aria-expanded', 'false');

    await userEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    const rule2 = await screen.findByRole('region', { name: 'Rule 2: rule-2' });
    expect(within(rule2).getByRole('textbox', { name: 'Name' })).toHaveValue('rule-2');
    expect(screen.getByRole('button', { name: /^rules/i })).toHaveTextContent('2 rules');
  });

  it('edits scan timeouts in seconds and picks list values from the catalogues', async () => {
    const stored = STORED + `scanning:
  clamav:
    enabled: true
    timeout: PT10S
  presidio:
    enabled: true
    entities: [US_SSN]
  tika:
    enabled: true
`;
    const calls = mockFetch((c) => {
      if (c.method === 'GET' && c.url === '/api/v1/policies/acme_corp') return policyResponse(stored, '"e1"', 4);
      if (c.url.endsWith('/validate')) return new Response('OK');
      if (c.method === 'PUT') return new Response('OK', { headers: { ETag: '"e2"', 'X-Policy-Version': '5' } });
      return new Response(null, { status: 404 });
    });
    workspace(['scanning', 'rules', 'relay']);
    await openSection(/^scanning/i);

    const timeout = screen.getByRole('spinbutton', { name: /malware scan timeout/i });
    expect(timeout).toHaveValue(10);
    await userEvent.clear(timeout);
    await userEvent.type(timeout, '20');

    // Stored codes show by their names; search by name to add another.
    expect(screen.getByText('US Social Security number')).toBeInTheDocument();
    await userEvent.type(screen.getByRole('combobox', { name: /search personal data types/i }), 'credit');
    await userEvent.click(await screen.findByRole('option', { name: /credit card number/i }));

    // Empty attachment list: placeholder names the built-in list; a custom MIME type can be added.
    const attach = screen.getByRole('combobox', { name: /search blocked attachment types/i });
    expect(attach).toHaveAttribute('placeholder', 'Built-in list (17 types)');
    await userEvent.type(attach, 'application/x-foo');
    await userEvent.click(await screen.findByRole('option', { name: /add .application\/x-foo./i }));

    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true));
    const body = calls.find((c) => c.method === 'PUT')!.body as string;
    expect(body).toContain('timeout: PT20S');
    expect(body).toMatch(/entities: \[ ?US_SSN, CREDIT_CARD ?\]/);
    expect(body).toMatch(/blockedMimeTypes:\s*(- )?\[?\s*-?\s*application\/x-foo/);
  });
});
