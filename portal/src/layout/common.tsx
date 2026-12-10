import {
  Badge, Button, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle,
  Field, Input, MessageBar, MessageBarBody, Text, Title2, makeStyles, tokens, type BadgeProps,
} from '@fluentui/react-components';
import { useState, type ReactNode } from 'react';
import { errorMessage } from '../api/problem';

const useStyles = makeStyles({
  head: { display: 'flex', alignItems: 'center', gap: tokens.spacingHorizontalM, flexWrap: 'wrap', marginBottom: tokens.spacingVerticalM },
  grow: { flexGrow: 1 },
  stack: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
});

export function PageHeader({ title, actions, children }: { title: string; actions?: ReactNode; children?: ReactNode }) {
  const s = useStyles();
  return (
    <>
      <div className={s.head}>
        <Title2 as="h1" className={s.grow}>{title}</Title2>
        {actions}
      </div>
      {children}
    </>
  );
}

export function ErrorBar({ error, title }: { error: unknown; title?: string }) {
  if (!error) return null;
  return (
    <MessageBar intent="error">
      <MessageBarBody>{title ? <><b>{title}</b> </> : null}{errorMessage(error)}</MessageBarBody>
    </MessageBar>
  );
}

/**
 * Confirmation for destructive actions. With `typeToConfirm`, the user must type that text
 * (used for deleting a customer).
 */
export function ConfirmDialog(props: {
  open: boolean;
  title: string;
  children: ReactNode;
  confirmLabel: string;
  onConfirm: () => Promise<unknown> | void;
  onClose: () => void;
  typeToConfirm?: string;
}) {
  const s = useStyles();
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const close = () => { setTyped(''); setError(null); props.onClose(); };
  return (
    <Dialog open={props.open} onOpenChange={(_, d) => !d.open && !busy && close()}>
      <DialogSurface>
        <DialogBody>
          <DialogTitle>{props.title}</DialogTitle>
          <DialogContent className={s.stack}>
            <div>{props.children}</div>
            {props.typeToConfirm && (
              <Field label={<>Type <b>{props.typeToConfirm}</b> to confirm</>}>
                <Input value={typed} onChange={(_, d) => setTyped(d.value)} />
              </Field>
            )}
            <ErrorBar error={error} />
          </DialogContent>
          <DialogActions>
            <Button
              appearance="primary"
              disabled={busy || (!!props.typeToConfirm && typed !== props.typeToConfirm)}
              onClick={async () => {
                setBusy(true);
                setError(null);
                try {
                  await props.onConfirm();
                  close();
                } catch (e) {
                  setError(e);
                } finally {
                  setBusy(false);
                }
              }}
            >
              {busy ? 'Working…' : props.confirmLabel}
            </Button>
            <Button disabled={busy} onClick={close}>Cancel</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}

const POLICY_STATE: Record<string, { label: string; color: BadgeProps['color'] }> = {
  UP_TO_DATE: { label: 'Up to date', color: 'success' },
  PENDING: { label: 'Update pending', color: 'warning' },
  OFFLINE: { label: 'Proxy offline', color: 'danger' },
  NEVER_POLLED: { label: 'Not yet polled', color: 'informative' },
  NO_POLICY: { label: 'No policy', color: 'subtle' },
};

export function PolicyStateBadge({ state }: { state?: string }) {
  const v = POLICY_STATE[state ?? ''] ?? { label: state ?? 'Unknown', color: 'subtle' as const };
  return <Badge appearance="tint" color={v.color}>{v.label}</Badge>;
}

const DEPLOYMENT_STATE: Record<string, BadgeProps['color']> = {
  READY: 'success', PENDING: 'informative', REMOVING: 'informative', FAILED: 'danger', REMOVE_FAILED: 'danger',
};

export function DeploymentBadge({ status }: { status?: string | null }) {
  if (!status) return <Text>—</Text>;
  return <Badge appearance="tint" color={DEPLOYMENT_STATE[status] ?? 'subtle'}>{status.replace('_', ' ').toLowerCase()}</Badge>;
}

/** Shows a secret once with a copy button. Used for generated SMTP passwords. */
export function ShowOnceDialog({ title, label, value, onClose }: { title: string; label: string; value: string | null; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <Dialog open={value !== null} modalType="alert">
      <DialogSurface>
        <DialogBody>
          <DialogTitle>{title}</DialogTitle>
          <DialogContent>
            <MessageBar intent="warning">
              <MessageBarBody>This is the only time it is shown. Copy it now.</MessageBarBody>
            </MessageBar>
            <Field label={label}>
              <Input readOnly value={value ?? ''} onFocus={(e) => e.target.select()} />
            </Field>
          </DialogContent>
          <DialogActions>
            <Button
              onClick={async () => {
                await navigator.clipboard?.writeText(value ?? '');
                setCopied(true);
              }}
            >
              {copied ? 'Copied' : 'Copy'}
            </Button>
            <Button appearance="primary" onClick={() => { setCopied(false); onClose(); }}>Done</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
