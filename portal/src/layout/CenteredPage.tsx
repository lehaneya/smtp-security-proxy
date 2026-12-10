import { makeStyles, tokens } from '@fluentui/react-components';
import type { ReactNode } from 'react';

const useStyles = makeStyles({
  root: {
    minHeight: '100vh',
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'center',
    justifyContent: 'center',
    gap: tokens.spacingVerticalL,
    padding: tokens.spacingHorizontalXXL,
  },
  logo: { width: '240px', maxWidth: '80vw' },
});

export function CenteredPage({ children }: { children: ReactNode }) {
  const s = useStyles();
  return (
    <main className={s.root}>
      <img className={s.logo} src="/logo.png" alt="AL Security" />
      {children}
    </main>
  );
}
