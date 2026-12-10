import {
  Button, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle, Field, Input,
  Radio, RadioGroup, Text, makeStyles, tokens,
} from '@fluentui/react-components';
import { AddRegular } from '@fluentui/react-icons';
import { useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api, ok } from '../api/client';
import { formatTime, keys, type CreatedSmtpUser, type SmtpUser } from '../api/hooks';
import { ConfirmDialog, ErrorBar, PageHeader, ShowOnceDialog } from '../layout/common';
import { useCustomerId } from '../layout/tenant';
import { PagedDataGrid, type PagedColumn } from '../paging/PagedDataGrid';
import { usePagedQuery } from '../paging/usePagedQuery';
import { SearchFilter } from './filters';

const useStyles = makeStyles({
  actions: { display: 'flex', gap: tokens.spacingHorizontalXS },
  stack: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
  toolbar: { display: 'flex', gap: tokens.spacingHorizontalM, alignItems: 'end', marginBottom: tokens.spacingVerticalM },
});

/** Accounts your own mail servers use for SMTP AUTH on the submission port. */
export function SmtpUsers() {
  const s = useStyles();
  const customerId = useCustomerId();
  const qc = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [shown, setShown] = useState<{ username: string; password: string } | null>(null);
  const [reset, setReset] = useState<string | null>(null);
  const [del, setDel] = useState<string | null>(null);

  const list = usePagedQuery<SmtpUser>(keys.smtpUsers(customerId), (query) =>
    ok(api.GET('/api/v1/customers/{customerId}/smtp-users', { params: { path: { customerId }, query } })),
  );
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: keys.smtpUsers(customerId) });
    void qc.invalidateQueries({ queryKey: keys.audit(customerId) });
  };

  const columns: PagedColumn<SmtpUser>[] = [
    { id: 'username', header: 'Username', sortKey: 'username', render: (u) => u.username },
    { id: 'createdAt', header: 'Created', render: (u) => formatTime(u.createdAt) },
    { id: 'updatedAt', header: 'Password changed', render: (u) => formatTime(u.updatedAt) },
    {
      id: 'actions', header: 'Actions', render: (u) => (
        <div className={s.actions}>
          <Button size="small" onClick={() => setReset(u.username!)}>Reset password</Button>
          <Button size="small" onClick={() => setDel(u.username!)}>Delete</Button>
        </div>
      ),
    },
  ];

  return (
    <>
      <PageHeader title="SMTP users" actions={<Button appearance="primary" icon={<AddRegular />} onClick={() => setAdding(true)}>Add user</Button>}>
        <Text block>Your mail servers sign in with these to send mail through the service.</Text>
      </PageHeader>
      <div className={s.toolbar}>
        <SearchFilter label="Search usernames" value={list.state.filters.q?.[0]} onChange={(v) => list.setFilter('q', v)} />
      </div>
      <PagedDataGrid label="SMTP users" noun="users" columns={columns} rows={list.rows} rowId={(u) => u.username!} paging={list}
        empty={<Text>No SMTP users yet.</Text>} />

      <AddUserDialog
        open={adding}
        customerId={customerId}
        onClose={() => setAdding(false)}
        onCreated={(c) => {
          setAdding(false);
          refresh();
          if (c.password) setShown({ username: c.username!, password: c.password });
        }}
      />

      <ConfirmDialog
        open={reset !== null}
        title={`Reset the password for ${reset}?`}
        confirmLabel="Generate new password"
        onClose={() => setReset(null)}
        onConfirm={async () => {
          const r: CreatedSmtpUser = await ok(api.PUT('/api/v1/customers/{customerId}/smtp-users/{username}/password', {
            params: { path: { customerId, username: reset! } }, body: {},
          }));
          refresh();
          if (r.password) setShown({ username: r.username!, password: r.password });
        }}
      >
        <Text>The old password stops working right away. Update every mail server that uses it.</Text>
      </ConfirmDialog>

      <ConfirmDialog
        open={del !== null}
        title={`Delete ${del}?`}
        confirmLabel="Delete"
        onClose={() => setDel(null)}
        onConfirm={async () => {
          await ok(api.DELETE('/api/v1/customers/{customerId}/smtp-users/{username}', { params: { path: { customerId, username: del! } } }));
          refresh();
        }}
      >
        <Text>Mail servers using this account can no longer send through the service.</Text>
      </ConfirmDialog>

      <ShowOnceDialog
        title={`Password for ${shown?.username}`}
        label="Password"
        value={shown?.password ?? null}
        onClose={() => setShown(null)}
      />
    </>
  );
}

function AddUserDialog({ open, customerId, onClose, onCreated }: {
  open: boolean; customerId: string; onClose: () => void; onCreated: (c: CreatedSmtpUser) => void;
}) {
  const s = useStyles();
  const [username, setUsername] = useState('');
  const [mode, setMode] = useState<'generate' | 'own'>('generate');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const close = () => { setUsername(''); setPassword(''); setMode('generate'); setError(null); onClose(); };
  return (
    <Dialog open={open} onOpenChange={(_, d) => !d.open && !busy && close()}>
      <DialogSurface>
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            setError(null);
            try {
              const c = await ok(api.POST('/api/v1/customers/{customerId}/smtp-users', {
                params: { path: { customerId } },
                body: { username, password: mode === 'own' ? password : undefined },
              }));
              setUsername(''); setPassword(''); setMode('generate');
              onCreated(c);
            } catch (err) {
              setError(err);
            } finally {
              setBusy(false);
            }
          }}
        >
          <DialogBody>
            <DialogTitle>Add SMTP user</DialogTitle>
            <DialogContent className={s.stack}>
              <Field label="Username" required hint="Letters, digits and . _ @ + -">
                <Input value={username} onChange={(_, d) => setUsername(d.value)} autoComplete="off" />
              </Field>
              <RadioGroup value={mode} onChange={(_, d) => setMode(d.value as 'generate' | 'own')} aria-label="Password">
                <Radio value="generate" label="Generate a strong password (shown once)" />
                <Radio value="own" label="Set my own password" />
              </RadioGroup>
              {mode === 'own' && (
                <Field label="Password" required hint="At least 12 characters">
                  <Input type="password" autoComplete="new-password" value={password} onChange={(_, d) => setPassword(d.value)} />
                </Field>
              )}
              <ErrorBar error={error} />
            </DialogContent>
            <DialogActions>
              <Button type="submit" appearance="primary" disabled={busy || !username || (mode === 'own' && !password)}>
                {busy ? 'Adding…' : 'Add user'}
              </Button>
              <Button onClick={close} disabled={busy}>Cancel</Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}
