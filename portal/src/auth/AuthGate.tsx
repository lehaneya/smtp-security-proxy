import { InMemoryWebStorage, WebStorageStateStore, type User } from 'oidc-client-ts';
import { useEffect, useRef, type ReactNode } from 'react';
import { AuthProvider, useAuth } from 'react-oidc-context';
import { Button, MessageBar, MessageBarBody, MessageBarTitle, Spinner } from '@fluentui/react-components';
import type { PortalConfig } from '../config';
import { setAuth } from '../api/client';
import { CenteredPage } from '../layout/CenteredPage';

/**
 * OIDC Authorization Code + PKCE (Cognito). The tokens live in memory only (InMemoryWebStorage),
 * never in localStorage or sessionStorage, and are renewed silently before they expire. A page
 * reload starts a new sign-in; the IdP's own session normally makes that a quick redirect.
 */
export function AuthGate({ config, children }: { config: PortalConfig; children: ReactNode }) {
  const { oidc } = config;
  if (!oidc.authority || !oidc.clientId) {
    return (
      <CenteredPage>
        <MessageBar intent="warning">
          <MessageBarBody>
            <MessageBarTitle>Sign-in isn't configured</MessageBarTitle>
            Set <code>oidc.authority</code> and <code>oidc.clientId</code> in <code>config.json</code>.
          </MessageBarBody>
        </MessageBar>
      </CenteredPage>
    );
  }
  return (
    <AuthProvider
      authority={oidc.authority}
      client_id={oidc.clientId}
      redirect_uri={oidc.redirectUri!}
      post_logout_redirect_uri={oidc.postLogoutRedirectUri}
      scope={oidc.scope}
      response_type="code"
      userStore={new WebStorageStateStore({ store: new InMemoryWebStorage() })}
      automaticSilentRenew
      onSigninCallback={(user: User | void) => {
        const returnTo = (user?.state as { returnTo?: string } | undefined)?.returnTo;
        window.history.replaceState({}, document.title, safeReturnTo(returnTo));
      }}
    >
      <SignedIn>{children}</SignedIn>
    </AuthProvider>
  );
}

/** Only same-origin paths; never an absolute URL from the state round trip. */
export function safeReturnTo(returnTo: string | undefined): string {
  return returnTo && returnTo.startsWith('/') && !returnTo.startsWith('//') ? returnTo : '/';
}

function SignedIn({ children }: { children: ReactNode }) {
  const auth = useAuth();
  const redirecting = useRef(false);

  // Keep the API client's view of the token current.
  const token = auth.user?.access_token;
  setAuth(
    () => token,
    () => {
      if (redirecting.current) return;
      redirecting.current = true;
      void auth.removeUser().then(() => auth.signinRedirect({ state: { returnTo: here() } }));
    },
  );

  const needsSignIn = !auth.isLoading && !auth.isAuthenticated && !auth.error && !auth.activeNavigator;
  useEffect(() => {
    if (needsSignIn && !redirecting.current) {
      redirecting.current = true;
      void auth.signinRedirect({ state: { returnTo: here() } });
    }
  }, [needsSignIn, auth]);

  if (auth.error) {
    return (
      <CenteredPage>
        <MessageBar intent="error">
          <MessageBarBody>
            <MessageBarTitle>Sign-in failed</MessageBarTitle>
            {auth.error.message}
          </MessageBarBody>
        </MessageBar>
        <Button appearance="primary" onClick={() => { redirecting.current = false; void auth.signinRedirect(); }}>
          Try again
        </Button>
      </CenteredPage>
    );
  }
  if (!auth.isAuthenticated) {
    return (
      <CenteredPage>
        <Spinner label="Signing in…" />
      </CenteredPage>
    );
  }
  return <>{children}</>;
}

function here(): string {
  return window.location.pathname + window.location.search;
}
