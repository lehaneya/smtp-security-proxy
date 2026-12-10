import { FluentProvider, MessageBar, MessageBarBody, MessageBarTitle, Spinner } from '@fluentui/react-components';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useState } from 'react';
import { Navigate, Outlet, RouterProvider, createBrowserRouter, useParams } from 'react-router';
import { AuthGate } from './auth/AuthGate';
import { useMe } from './api/hooks';
import { ApiError, errorMessage } from './api/problem';
import type { PortalConfig } from './config';
import { ConfigContext } from './configContext';
import { AppShell } from './layout/AppShell';
import { CenteredPage } from './layout/CenteredPage';
import { CUSTOMER_ID } from './layout/tenant';
import { useDarkMode } from './layout/theme-mode';
import { AuditLog, OperatorAuditLog } from './pages/AuditLog';
import { Overview } from './pages/Overview';
import { PolicyHistory } from './pages/PolicyHistory';
import { DomainsPage, PolicyPage, WebhookPage } from './pages/PolicyPages';
import { Quarantine } from './pages/Quarantine';
import { SmtpUsers } from './pages/SmtpUsers';
import { TenantDetail } from './pages/operator/TenantDetail';
import { Tenants } from './pages/operator/Tenants';
import { darkTheme, lightTheme } from './theme';

export function makeQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 15_000,
        refetchOnWindowFocus: true,
        // Retrying 4xx only repeats the same answer.
        retry: (count, e) => !(e instanceof ApiError && e.status < 500) && count < 2,
      },
    },
  });
}

/** Where "/" goes: a customer user to their own service, an operator to the tenant list. */
function Home() {
  const me = useMe();
  if (me.isLoading) return <Spinner label="Loading…" />;
  if (me.isError) return <MessageBar intent="error"><MessageBarBody>{errorMessage(me.error)}</MessageBarBody></MessageBar>;
  if (me.data?.role === 'OPERATOR') return <Navigate to="/operator/tenants" replace />;
  if (me.data?.role === 'CUSTOMER' && me.data.customerId) return <Navigate to={`/c/${me.data.customerId}`} replace />;
  return <NotLinked />;
}

function NotLinked() {
  return (
    <MessageBar intent="warning">
      <MessageBarBody>
        <MessageBarTitle>Your sign-in isn't linked to a customer</MessageBarTitle>
        Ask your administrator to add you to your organisation's account.
      </MessageBarBody>
    </MessageBar>
  );
}

/** Tenant screens: operators see any tenant; customer users only their own. */
function TenantRoute() {
  const { customerId = '' } = useParams();
  const me = useMe();
  if (me.isLoading) return <Spinner />;
  if (!CUSTOMER_ID.test(customerId)) return <Navigate to="/" replace />;
  const role = me.data?.role;
  if (role === 'CUSTOMER' && me.data?.customerId !== customerId) return <Navigate to={`/c/${me.data?.customerId}`} replace />;
  if (role !== 'CUSTOMER' && role !== 'OPERATOR') return <NotLinked />;
  return <Outlet />;
}

function OperatorRoute() {
  const me = useMe();
  if (me.isLoading) return <Spinner />;
  // Hidden unless the token carries the operator role (9a); the API enforces it regardless.
  if (me.data?.role !== 'OPERATOR') return <Navigate to="/" replace />;
  return <Outlet />;
}

export const routes = [
  {
    path: '/',
    element: <AppShell />,
    children: [
      { index: true, element: <Home /> },
      { path: 'auth/callback', element: <Navigate to="/" replace /> },
      {
        path: 'c/:customerId',
        element: <TenantRoute />,
        children: [
          { index: true, element: <Overview /> },
          { path: 'policy', element: <PolicyPage /> },
          { path: 'policy/history', element: <PolicyHistory /> },
          { path: 'domains', element: <DomainsPage /> },
          { path: 'smtp-users', element: <SmtpUsers /> },
          { path: 'webhook', element: <WebhookPage /> },
          { path: 'quarantine', element: <Quarantine /> },
          { path: 'quarantine/:messageId', element: <Quarantine /> },
          { path: 'audit', element: <AuditLog /> },
        ],
      },
      {
        path: 'operator',
        element: <OperatorRoute />,
        children: [
          { index: true, element: <Navigate to="tenants" replace /> },
          { path: 'tenants', element: <Tenants /> },
          { path: 'tenants/:customerId', element: <TenantDetail /> },
          { path: 'audit', element: <OperatorAuditLog /> },
        ],
      },
      { path: '*', element: <Navigate to="/" replace /> },
    ],
  },
];

const queryClient = makeQueryClient();

/**
 * Created only once signed in: the sign-in callback puts the deep link the user started from
 * back into the address bar, and the router reads the location when it is created.
 */
function SignedInRouter() {
  const [router] = useState(() => createBrowserRouter(routes));
  return <RouterProvider router={router} />;
}

export function App({ config }: { config: PortalConfig }) {
  const dark = useDarkMode();
  return (
    <FluentProvider theme={dark ? darkTheme : lightTheme} style={{ minHeight: '100vh' }}>
      <ConfigContext.Provider value={config}>
        <AuthGate config={config}>
          <QueryClientProvider client={queryClient}>
            <SignedInRouter />
          </QueryClientProvider>
        </AuthGate>
      </ConfigContext.Provider>
    </FluentProvider>
  );
}

export function StartupError({ error }: { error: unknown }) {
  return (
    <FluentProvider theme={lightTheme}>
      <CenteredPage>
        <MessageBar intent="error">
          <MessageBarBody>
            <MessageBarTitle>The portal could not start</MessageBarTitle>
            {errorMessage(error)}
          </MessageBarBody>
        </MessageBar>
      </CenteredPage>
    </FluentProvider>
  );
}
