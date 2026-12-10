import createClient, { type Middleware } from 'openapi-fetch';
import type { components, paths } from './schema';
import { ApiError, defaultTitle, toApiError, type Problem } from './problem';

export type Schemas = components['schemas'];

/**
 * The bearer token comes from the OIDC session (auth/AuthGate.tsx), which keeps it in memory
 * only. Never X-API-Key: keys stay out of browsers, and CORS refuses that header (9c).
 */
let tokenSource: () => string | undefined = () => undefined;
let onUnauthorized: () => void = () => {};

export function setAuth(token: () => string | undefined, unauthorized: () => void): void {
  tokenSource = token;
  onUnauthorized = unauthorized;
}

let baseUrl = '';
export function setApiBaseUrl(url: string): void {
  baseUrl = url;
  api = makeClient();
}

const auth: Middleware = {
  onRequest({ request }) {
    const token = tokenSource();
    if (token) request.headers.set('Authorization', `Bearer ${token}`);
    return request;
  },
  onResponse({ response }) {
    if (response.status === 401) onUnauthorized();
    return response;
  },
};

function makeClient() {
  const c = createClient<paths>({
    baseUrl,
    // Looked up per request, not captured at load, so tests can stand in for fetch.
    fetch: (request) => globalThis.fetch(request),
    // Spring reads repeated ?sort=a&sort=b; openapi-fetch's default "form, explode" matches.
    querySerializer: { array: { style: 'form', explode: true } },
  });
  c.use(auth);
  return c;
}

export let api = makeClient();

/** Unwraps an openapi-fetch result, turning any non-2xx into an ApiError. */
export async function ok<T>(p: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  const { data, error, response } = await p;
  if (!response.ok) throw fromParsedError(response, error);
  return data as T;
}

/** openapi-fetch has already read the error body: JSON as an object, anything else as text. */
function fromParsedError(response: Response, error: unknown): ApiError {
  let problem: Problem = { status: response.status };
  if (error && typeof error === 'object') problem = { ...(error as object), status: response.status };
  else if (typeof error === 'string' && error.trim()) problem.detail = error.trim().slice(0, 500);
  if (!problem.detail && !problem.title) problem.title = defaultTitle(response.status);
  return new ApiError(response.status, problem, response.headers);
}

/**
 * Raw requests for the endpoints whose bodies are policy documents (YAML or JSON text), where
 * the Content-Type and ETag matter and the typed client would parse or re-serialise them.
 */
export async function rawFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  const token = tokenSource();
  if (token) headers.set('Authorization', `Bearer ${token}`);
  const res = await fetch(`${baseUrl}${path}`, { ...init, headers });
  if (res.status === 401) onUnauthorized();
  return res;
}

export async function rawOk(path: string, init: RequestInit = {}): Promise<Response> {
  const res = await rawFetch(path, init);
  if (!res.ok) throw await toApiError(res);
  return res;
}
