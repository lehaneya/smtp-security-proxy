import { describe, expect, it } from 'vitest';
import { safeReturnTo } from './auth/AuthGate';
import { parseConfig } from './config';

describe('config.json', () => {
  it('defaults the redirect URIs to this origin', () => {
    const c = parseConfig({ oidc: { authority: 'https://idp', clientId: 'abc' } }, 'https://portal.example');
    expect(c).toMatchObject({
      apiBaseUrl: '',
      brandName: 'AL Security',
      oidc: { redirectUri: 'https://portal.example/auth/callback', postLogoutRedirectUri: 'https://portal.example/' },
    });
  });

  it('accepts an absolute API URL and refuses anything else', () => {
    expect(parseConfig({ apiBaseUrl: 'https://api.example/' }, 'x').apiBaseUrl).toBe('https://api.example');
    expect(() => parseConfig({ apiBaseUrl: '/api' }, 'x')).toThrow('absolute');
    expect(() => parseConfig({ apiBaseUrl: 'javascript:alert(1)' }, 'x')).toThrow();
    expect(() => parseConfig('nope', 'x')).toThrow();
  });

  it('only returns to same-origin paths after sign-in', () => {
    expect(safeReturnTo('/c/acme/quarantine?page=2')).toBe('/c/acme/quarantine?page=2');
    expect(safeReturnTo('//evil.example/')).toBe('/');
    expect(safeReturnTo('https://evil.example/')).toBe('/');
    expect(safeReturnTo(undefined)).toBe('/');
  });
});
