import {
  Avatar, Button, Menu, MenuItem, MenuList, MenuPopover, MenuTrigger, NavDrawer, NavDrawerBody,
  NavItem, NavSectionHeader, Text, Toaster, makeStyles, tokens, Hamburger, Tooltip,
} from '@fluentui/react-components';
import {
  BuildingMultipleRegular, BoardRegular, DocumentTextRegular, HistoryRegular, GlobeRegular,
  PeopleRegular, PlugConnectedRegular, ShieldRegular, ClipboardTaskListLtrRegular, SignOutRegular,
} from '@fluentui/react-icons';
import { useState } from 'react';
import { Outlet, useLocation, useNavigate } from 'react-router';
import { useAuth } from 'react-oidc-context';
import { useMe } from '../api/hooks';
import { usePortalConfig } from '../configContext';
import { TOASTER_ID } from './toaster';

const useStyles = makeStyles({
  root: { display: 'flex', flexDirection: 'column', minHeight: '100vh', backgroundColor: tokens.colorNeutralBackground2 },
  header: {
    display: 'flex',
    alignItems: 'center',
    gap: tokens.spacingHorizontalM,
    paddingInline: tokens.spacingHorizontalL,
    height: '52px',
    backgroundColor: tokens.colorBrandBackground2,
    borderBottom: `${tokens.strokeWidthThin} solid ${tokens.colorNeutralStroke2}`,
  },
  logo: { height: '28px' },
  brand: { fontWeight: tokens.fontWeightSemibold },
  spacer: { flexGrow: 1 },
  body: { display: 'flex', flexGrow: 1, minHeight: 0 },
  nav: { minWidth: '220px' },
  main: {
    flexGrow: 1,
    minWidth: 0,
    padding: tokens.spacingHorizontalXXL,
    backgroundColor: tokens.colorNeutralBackground1,
  },
  skip: {
    position: 'absolute',
    left: '-9999px',
    ':focus': { left: tokens.spacingHorizontalS, top: tokens.spacingVerticalS, zIndex: 10 },
  },
});

interface Link { to: string; label: string; icon: JSX.Element }

export function AppShell() {
  const s = useStyles();
  const me = useMe();
  const auth = useAuth();
  const cfg = usePortalConfig();
  const nav = useNavigate();
  const loc = useLocation();
  const [open, setOpen] = useState(true);

  const tenant = /^\/c\/([^/]+)/.exec(loc.pathname)?.[1];
  const operator = me.data?.role === 'OPERATOR';

  const tenantLinks: Link[] = tenant
    ? [
        { to: `/c/${tenant}`, label: 'Overview', icon: <BoardRegular /> },
        { to: `/c/${tenant}/policy`, label: 'Policy', icon: <DocumentTextRegular /> },
        { to: `/c/${tenant}/policy/history`, label: 'Policy history', icon: <HistoryRegular /> },
        { to: `/c/${tenant}/domains`, label: 'Domains & limits', icon: <GlobeRegular /> },
        { to: `/c/${tenant}/smtp-users`, label: 'SMTP users', icon: <PeopleRegular /> },
        { to: `/c/${tenant}/webhook`, label: 'Webhook', icon: <PlugConnectedRegular /> },
        { to: `/c/${tenant}/quarantine`, label: 'Quarantine', icon: <ShieldRegular /> },
        { to: `/c/${tenant}/audit`, label: 'Audit log', icon: <ClipboardTaskListLtrRegular /> },
      ]
    : [];
  const operatorLinks: Link[] = operator
    ? [
        { to: '/operator/tenants', label: 'Tenants', icon: <BuildingMultipleRegular /> },
        { to: '/operator/audit', label: 'Audit log (all)', icon: <ClipboardTaskListLtrRegular /> },
      ]
    : [];
  // Longest matching link is the selected one (so /policy/history doesn't select /policy).
  const all = [...tenantLinks, ...operatorLinks];
  const selected = all
    .filter((l) => loc.pathname === l.to || loc.pathname.startsWith(l.to + '/'))
    .sort((a, b) => b.to.length - a.to.length)[0]?.to;

  const signOut = async () => {
    const logoutUrl = cfg.oidc.logoutUrl;
    await auth.removeUser();
    if (logoutUrl) {
      // Cognito: /logout?client_id=…&logout_uri=…
      const u = new URL(logoutUrl);
      u.searchParams.set('client_id', cfg.oidc.clientId);
      u.searchParams.set('logout_uri', cfg.oidc.postLogoutRedirectUri ?? window.location.origin + '/');
      window.location.assign(u.toString());
    } else {
      await auth.signoutRedirect().catch(() => window.location.assign('/'));
    }
  };

  // Real links (open in a new tab works); a plain click navigates in the app.
  const follow = (e: React.MouseEvent, to: string) => {
    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    nav(to);
  };

  const name = me.data?.username ?? auth.user?.profile.email ?? 'Signed in';

  return (
    <div className={s.root}>
      <a href="#main" className={s.skip}>Skip to content</a>
      <header className={s.header}>
        <Tooltip content="Navigation" relationship="label">
          <Hamburger onClick={() => setOpen(!open)} aria-expanded={open} />
        </Tooltip>
        <img className={s.logo} src="/logo-mark.png" alt="" />
        <Text className={s.brand} size={400}>{cfg.brandName}</Text>
        {tenant && <Text>· {tenant}</Text>}
        <span className={s.spacer} />
        {operator && <Text size={200}>Operator</Text>}
        <Menu>
          <MenuTrigger disableButtonEnhancement>
            <Button appearance="subtle" icon={<Avatar name={name} size={24} />}>{name}</Button>
          </MenuTrigger>
          <MenuPopover>
            <MenuList>
              <MenuItem icon={<SignOutRegular />} onClick={() => void signOut()}>Sign out</MenuItem>
            </MenuList>
          </MenuPopover>
        </Menu>
      </header>
      <div className={s.body}>
        <NavDrawer
          className={s.nav}
          open={open}
          type="inline"
          selectedValue={selected}
          aria-label="Main navigation"
        >
          <NavDrawerBody>
            {tenantLinks.length > 0 && <NavSectionHeader>{operator ? `Tenant ${tenant}` : 'Your service'}</NavSectionHeader>}
            {tenantLinks.map((l) => (
              <NavItem key={l.to} value={l.to} icon={l.icon} href={l.to} onClick={(e) => follow(e, l.to)}>
                {l.label}
              </NavItem>
            ))}
            {operatorLinks.length > 0 && <NavSectionHeader>Operator</NavSectionHeader>}
            {operatorLinks.map((l) => (
              <NavItem key={l.to} value={l.to} icon={l.icon} href={l.to} onClick={(e) => follow(e, l.to)}>
                {l.label}
              </NavItem>
            ))}
          </NavDrawerBody>
        </NavDrawer>
        <main id="main" className={s.main} tabIndex={-1}>
          <Outlet />
        </main>
      </div>
      <Toaster toasterId={TOASTER_ID} position="top-end" />
    </div>
  );
}
