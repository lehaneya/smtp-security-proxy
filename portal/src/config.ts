/**
 * Runtime settings, fetched from /config.json before the app renders. The same dist/ runs on
 * S3+CloudFront (cross-origin API) and on lean k3s (same origin), so nothing here is built in.
 */
export interface PortalConfig {
  /** "" = same origin (lean: Traefik routes /api to management-api). Absolute URL = cross-origin. */
  apiBaseUrl: string;
  brandName: string;
  oidc: {
    /** Issuer URL, e.g. https://cognito-idp.<region>.amazonaws.com/<pool-id>. Empty = sign-in not configured. */
    authority: string;
    clientId: string;
    /** Defaults to <origin>/auth/callback. */
    redirectUri?: string;
    /** Defaults to <origin>/. */
    postLogoutRedirectUri?: string;
    scope?: string;
    /** Cognito has no end_session_endpoint in discovery; set its /logout URL here. */
    logoutUrl?: string;
  };
}

export function parseConfig(raw: unknown, origin: string): PortalConfig {
  if (!raw || typeof raw !== 'object') throw new Error('config.json is not an object');
  const r = raw as Record<string, unknown>;
  const oidc = (r.oidc ?? {}) as Record<string, unknown>;
  const str = (v: unknown, name: string): string => {
    if (v === undefined || v === null) return '';
    if (typeof v !== 'string') throw new Error(`config.json: ${name} must be a string`);
    return v;
  };
  const apiBaseUrl = str(r.apiBaseUrl, 'apiBaseUrl').replace(/\/+$/, '');
  if (apiBaseUrl && !/^https?:\/\/[^/]+/.test(apiBaseUrl)) {
    throw new Error('config.json: apiBaseUrl must be empty or an absolute http(s) URL');
  }
  return {
    apiBaseUrl,
    brandName: str(r.brandName, 'brandName') || 'AL Security',
    oidc: {
      authority: str(oidc.authority, 'oidc.authority'),
      clientId: str(oidc.clientId, 'oidc.clientId'),
      redirectUri: str(oidc.redirectUri, 'oidc.redirectUri') || `${origin}/auth/callback`,
      postLogoutRedirectUri: str(oidc.postLogoutRedirectUri, 'oidc.postLogoutRedirectUri') || `${origin}/`,
      scope: str(oidc.scope, 'oidc.scope') || 'openid email profile',
      logoutUrl: str(oidc.logoutUrl, 'oidc.logoutUrl') || undefined,
    },
  };
}

export async function loadConfig(): Promise<PortalConfig> {
  const res = await fetch('/config.json', { cache: 'no-store' });
  if (!res.ok) throw new Error(`config.json: HTTP ${res.status}`);
  return parseConfig(await res.json(), window.location.origin);
}
