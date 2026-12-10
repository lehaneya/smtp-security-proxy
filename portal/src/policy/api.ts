import { useQuery } from '@tanstack/react-query';
import { rawFetch, rawOk } from '../api/client';
import { toApiError } from '../api/problem';
import { keys } from '../api/hooks';
import { formatOf, type PolicyFormat } from './document';

/** A stored policy as the editor needs it: verbatim text plus the ETag for If-Match. */
export interface StoredPolicy {
  text: string;
  format: PolicyFormat;
  contentType: string;
  etag: string;
  version: number;
}

const path = (customerId: string) => `/api/v1/policies/${encodeURIComponent(customerId)}`;

async function stored(res: Response): Promise<StoredPolicy> {
  const contentType = (res.headers.get('Content-Type') ?? 'application/yaml').split(';')[0].trim();
  return {
    text: await res.text(),
    format: formatOf(contentType),
    contentType,
    etag: res.headers.get('ETag') ?? '',
    version: Number(res.headers.get('X-Policy-Version') ?? 0),
  };
}

/** null = the customer has no policy yet (404 on a customer that exists). */
export async function fetchPolicy(customerId: string): Promise<StoredPolicy | null> {
  const res = await rawFetch(path(customerId), { cache: 'no-store' });
  if (res.status === 404) {
    // Tell "no policy" from "no customer": the customer record answers 404 only for the latter.
    const c = await rawFetch(`/api/v1/customers/${encodeURIComponent(customerId)}`);
    if (c.ok) return null;
  }
  if (!res.ok) throw await toApiError(res);
  return stored(res);
}

/**
 * The cached policy carries its own ETag, so the save always names the version that was
 * actually shown.
 */
export function usePolicy(customerId: string) {
  return useQuery({
    queryKey: keys.policy(customerId),
    queryFn: () => fetchPolicy(customerId),
    staleTime: 0,
  });
}

export async function fetchVersion(customerId: string, version: number): Promise<StoredPolicy> {
  return stored(await rawOk(`${path(customerId)}/versions/${version}`));
}

/** Dry run: resolves when valid, throws an ApiError with `problem.errors` when not. */
export async function validatePolicy(customerId: string, text: string, contentType: string): Promise<void> {
  await rawOk(`${path(customerId)}/validate`, {
    method: 'POST',
    headers: { 'Content-Type': contentType },
    body: text,
  });
}

/**
 * PUT with If-Match (or If-None-Match: * to create the first policy). Portal logins must send
 * one of them (9c); a 412 means someone else saved first.
 */
export async function savePolicy(
  customerId: string,
  text: string,
  contentType: string,
  etag: string | null,
): Promise<StoredPolicy> {
  const headers: Record<string, string> = { 'Content-Type': contentType };
  if (etag) headers['If-Match'] = etag;
  else headers['If-None-Match'] = '*';
  const res = await rawOk(path(customerId), { method: 'PUT', headers, body: text });
  // Stored verbatim, so the new version is what was sent, under the ETag the PUT returns.
  return {
    text,
    format: formatOf(contentType),
    contentType,
    etag: res.headers.get('ETag') ?? '',
    version: Number(res.headers.get('X-Policy-Version') ?? 0),
  };
}

export async function restoreVersion(customerId: string, version: number, etag: string | null): Promise<void> {
  const headers: Record<string, string> = {};
  if (etag) headers['If-Match'] = etag;
  else headers['If-None-Match'] = '*';
  await rawOk(`${path(customerId)}/versions/${version}/restore`, { method: 'POST', headers });
}
