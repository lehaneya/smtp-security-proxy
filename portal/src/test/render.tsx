import { FluentProvider, Toaster } from '@fluentui/react-components';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render } from '@testing-library/react';
import type { ReactNode } from 'react';
import { RouterProvider, createMemoryRouter } from 'react-router';
import { ConfigContext } from '../configContext';
import { TOASTER_ID } from '../layout/toaster';
import { lightTheme } from '../theme';

/** Renders `element` at `path` (pattern `route`) with the providers the app uses. */
export function renderAt(element: ReactNode, { path, route }: { path: string; route: string }) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const router = createMemoryRouter([{ path: route, element }], { initialEntries: [path] });
  const utils = render(
    <FluentProvider theme={lightTheme}>
      <ConfigContext.Provider value={{ apiBaseUrl: '', brandName: 'AL Security', oidc: { authority: 'x', clientId: 'y' } }}>
        <QueryClientProvider client={qc}>
          <RouterProvider router={router} />
          <Toaster toasterId={TOASTER_ID} />
        </QueryClientProvider>
      </ConfigContext.Provider>
    </FluentProvider>,
  );
  return { ...utils, router, qc };
}

export interface Call { method: string; url: string; headers: Headers; body: string | null }

/**
 * A fetch stand-in: `handler` answers each request; every request is recorded. openapi-fetch
 * passes a Request object, rawFetch a URL plus init; both are normalised.
 */
export function mockFetch(handler: (c: Call) => Response | Promise<Response>) {
  const calls: Call[] = [];
  const fn = async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(new URL(String(input), 'http://portal.test'), init);
    const body = req.body ? await req.text() : null;
    const url = new URL(req.url, 'http://portal.test');
    const c = { method: req.method, url: url.pathname + url.search, headers: req.headers, body };
    calls.push(c);
    return handler(c);
  };
  globalThis.fetch = fn as typeof fetch;
  return calls;
}

export const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
