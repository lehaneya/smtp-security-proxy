import {
  Button, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle, Field, Input,
  Text, makeStyles, tokens,
} from '@fluentui/react-components';
import { AddRegular, DismissRegular } from '@fluentui/react-icons';
import { useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useNavigate } from 'react-router';
import { api, ok } from '../../api/client';
import { formatTime, keys, type TenantOverview } from '../../api/hooks';
import { DeploymentBadge, ErrorBar, PageHeader, PolicyStateBadge } from '../../layout/common';
import { CUSTOMER_ID } from '../../layout/tenant';
import { PagedDataGrid, type PagedColumn } from '../../paging/PagedDataGrid';
import { usePagedQuery } from '../../paging/usePagedQuery';
import { MultiChoiceFilter, SearchFilter } from '../filters';

const useStyles = makeStyles({
  filters: { display: 'flex', flexWrap: 'wrap', gap: tokens.spacingHorizontalM, alignItems: 'end', marginBottom: tokens.spacingVerticalM },
  stack: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
});

const DEPLOYMENT_FILTER = ['READY', 'PENDING', 'FAILED', 'REMOVING', 'REMOVE_FAILED', 'NONE'].map((v) => ({
  value: v, label: v === 'NONE' ? 'No proxy' : v.replace('_', ' ').toLowerCase(),
}));

/** Operator only: every tenant with its provisioning and policy status. */
export function Tenants() {
  const s = useStyles();
  const nav = useNavigate();
  const [creating, setCreating] = useState(false);
  const list = usePagedQuery<TenantOverview>(keys.tenants, (query) =>
    ok(api.GET('/admin/v1/tenants', { params: { query: query as never } })),
    // Provisioning runs in the background; keep the status current.
    { refetchInterval: 15_000 },
  );
  const f = list.state.filters;
  const columns: PagedColumn<TenantOverview>[] = [
    { id: 'customerId', header: 'Customer ID', sortKey: 'customerId', render: (t) => <code>{t.customerId}</code> },
    { id: 'displayName', header: 'Name', sortKey: 'displayName', render: (t) => t.displayName },
    { id: 'deployment', header: 'Proxy', render: (t) => <DeploymentBadge status={t.deployment?.status} /> },
    { id: 'hostname', header: 'Hostname', render: (t) => t.deployment?.hostname ?? '—' },
    { id: 'policy', header: 'Policy', render: (t) => <PolicyStateBadge state={t.policy?.state} /> },
    { id: 'createdAt', header: 'Created', sortKey: 'createdAt', render: (t) => formatTime(t.createdAt) },
  ];
  return (
    <>
      <PageHeader title="Tenants" actions={<Button appearance="primary" icon={<AddRegular />} onClick={() => setCreating(true)}>New customer</Button>} />
      <div className={s.filters} role="search" aria-label="Filter tenants">
        <SearchFilter label="Search ID or name" value={f.q?.[0]} onChange={(v) => list.setFilter('q', v)} />
        <MultiChoiceFilter label="Proxy status" values={f.deployment ?? []} options={DEPLOYMENT_FILTER} onChange={(v) => list.setFilter('deployment', v)} />
        {Object.keys(f).length > 0 && <Button icon={<DismissRegular />} onClick={list.clearFilters}>Clear filters</Button>}
      </div>
      <PagedDataGrid label="Tenants" noun="tenants" columns={columns} rows={list.rows} rowId={(t) => t.customerId!} paging={list}
        onRowClick={(t) => nav(`/operator/tenants/${t.customerId}`)} empty={<Text>No tenants match.</Text>} />
      <CreateCustomerDialog open={creating} onClose={() => setCreating(false)} onCreated={(id) => nav(`/operator/tenants/${id}`)} />
    </>
  );
}

function CreateCustomerDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (id: string) => void }) {
  const s = useStyles();
  const qc = useQueryClient();
  const [id, setId] = useState('');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const idError = id && !CUSTOMER_ID.test(id) ? 'Lowercase letters, digits and _, starting with a letter (2–63 characters)' : undefined;
  const close = () => { setId(''); setName(''); setEmail(''); setError(null); onClose(); };
  return (
    <Dialog open={open} onOpenChange={(_, d) => !d.open && !busy && close()}>
      <DialogSurface>
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            setError(null);
            try {
              // PUT creates; refuse to overwrite an existing customer from this dialog.
              const exists = await api.GET('/api/v1/customers/{customerId}', { params: { path: { customerId: id } } });
              if (exists.response.ok) throw new Error(`Customer ${id} already exists.`);
              await ok(api.PUT('/api/v1/customers/{customerId}', { params: { path: { customerId: id } }, body: { displayName: name, contactEmail: email } }));
              void qc.invalidateQueries({ queryKey: keys.tenants });
              close();
              onCreated(id);
            } catch (err) {
              setError(err);
            } finally {
              setBusy(false);
            }
          }}
        >
          <DialogBody>
            <DialogTitle>New customer</DialogTitle>
            <DialogContent className={s.stack}>
              <Field label="Customer ID" required validationMessage={idError} hint="Permanent; used in URLs and schema names">
                <Input value={id} onChange={(_, d) => setId(d.value.trim())} />
              </Field>
              <Field label="Display name" required>
                <Input value={name} onChange={(_, d) => setName(d.value)} />
              </Field>
              <Field label="Contact email" required>
                <Input type="email" value={email} onChange={(_, d) => setEmail(d.value)} />
              </Field>
              <ErrorBar error={error} />
            </DialogContent>
            <DialogActions>
              <Button type="submit" appearance="primary" disabled={busy || !id || !!idError || !name.trim() || !email.trim()}>
                {busy ? 'Creating…' : 'Create'}
              </Button>
              <Button onClick={close} disabled={busy}>Cancel</Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}
