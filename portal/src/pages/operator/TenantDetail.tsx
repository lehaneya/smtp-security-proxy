import {
  Button, Card, CardHeader, Field, Input, MessageBar, MessageBarBody, Spinner, Text, Title3,
  makeStyles, tokens,
} from '@fluentui/react-components';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router';
import { api, ok } from '../../api/client';
import { ApiError } from '../../api/problem';
import { formatTime, keys, useCustomer } from '../../api/hooks';
import { ConfirmDialog, DeploymentBadge, ErrorBar, PageHeader } from '../../layout/common';
import { RouterLink } from '../../layout/RouterLink';
import { AiPlanCard } from './AiPlanCard';

const useStyles = makeStyles({
  cards: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalL, maxWidth: '900px' },
  facts: { display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: `${tokens.spacingVerticalXS} ${tokens.spacingHorizontalL}`, margin: 0 },
  grid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: tokens.spacingHorizontalM },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, flexWrap: 'wrap' },
  pre: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, whiteSpace: 'pre-wrap', maxHeight: '240px', overflow: 'auto' },
});

const RUNNING = new Set(['PENDING', 'REMOVING']);

/** Operator only: one customer, its proxy deployment, and delete. */
export function TenantDetail() {
  const s = useStyles();
  const { customerId = '' } = useParams();
  const qc = useQueryClient();
  const nav = useNavigate();
  const customer = useCustomer(customerId);
  const deployment = useQuery({
    queryKey: keys.deployment(customerId),
    queryFn: async () => {
      const r = await api.GET('/admin/v1/tenants/{customerId}/deployment', { params: { path: { customerId } } });
      if (r.response.status === 404) return null;
      return ok(Promise.resolve(r));
    },
    refetchInterval: (q) => (q.state.data && RUNNING.has(q.state.data.status ?? '') ? 5_000 : false),
  });
  const d = deployment.data;

  const [form, setForm] = useState({ hostname: '', relayHost: '', relayPort: '' });
  useEffect(() => {
    if (d) setForm({ hostname: d.hostname ?? '', relayHost: d.relayHost ?? '', relayPort: d.relayPort ? String(d.relayPort) : '' });
  }, [d?.hostname, d?.relayHost, d?.relayPort]); // eslint-disable-line react-hooks/exhaustive-deps
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [confirm, setConfirm] = useState<'remove' | 'delete' | null>(null);

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: keys.deployment(customerId) });
    void qc.invalidateQueries({ queryKey: keys.tenants });
    void qc.invalidateQueries({ queryKey: ['audit-all'] });
  };

  const apply = async () => {
    setBusy(true);
    setError(null);
    try {
      await ok(api.PUT('/admin/v1/tenants/{customerId}/deployment', {
        params: { path: { customerId } },
        body: { hostname: form.hostname.trim(), relayHost: form.relayHost.trim(), relayPort: form.relayPort ? Number(form.relayPort) : undefined },
      }));
      refresh();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  if (customer.isLoading) return <Spinner />;
  if (customer.error) return <ErrorBar error={customer.error} />;
  const c = customer.data!;
  const running = !!d && RUNNING.has(d.status ?? '');

  return (
    <>
      <PageHeader title={c.displayName ?? customerId} actions={<Button as="a" href={`/c/${customerId}`} onClick={(e) => { e.preventDefault(); nav(`/c/${customerId}`); }}>Open tenant screens</Button>} />
      <div className={s.cards}>
        <Card>
          <CardHeader header={<Title3 as="h2">Customer</Title3>} />
          <dl className={s.facts}>
            <dt>ID</dt><dd><code>{c.customerId}</code></dd>
            <dt>Contact</dt><dd>{c.contactEmail}</dd>
            <dt>Created</dt><dd>{formatTime(c.createdAt)}</dd>
          </dl>
        </Card>

        <Card>
          <CardHeader header={<Title3 as="h2">Proxy</Title3>} action={<DeploymentBadge status={d?.status} />} />
          {deployment.isLoading ? <Spinner size="small" /> : (
            <>
              {d ? (
                <dl className={s.facts}>
                  <dt>Hostname</dt><dd>{d.hostname}</dd>
                  <dt>Ports</dt><dd>SMTP {d.smtpPort}, submission {d.submissionPort}</dd>
                  <dt>Relay</dt><dd>{d.relayHost}:{d.relayPort}</dd>
                  <dt>Attempt</dt><dd>{d.attempt}, requested by {d.requestedBy}, {formatTime(d.updatedAt)}</dd>
                </dl>
              ) : <Text>No proxy is deployed for this customer.</Text>}
              {d?.message && <pre className={s.pre} aria-label="Last job message">{d.message}</pre>}
              {running && <Spinner size="tiny" label={d?.status === 'PENDING' ? 'Provisioning…' : 'Removing…'} />}
              <div className={s.grid}>
                <Field label="Hostname" required hint="MX name, e.g. mail.example.com">
                  <Input value={form.hostname} onChange={(_, v) => setForm({ ...form, hostname: v.value })} />
                </Field>
                <Field label="Relay host" required hint="The customer's mail server">
                  <Input value={form.relayHost} onChange={(_, v) => setForm({ ...form, relayHost: v.value })} />
                </Field>
                <Field label="Relay port" hint="Blank means 25">
                  <Input type="number" min={1} max={65535} value={form.relayPort} onChange={(_, v) => setForm({ ...form, relayPort: v.value })} />
                </Field>
              </div>
              <ErrorBar error={error} />
              <div className={s.row}>
                <Button appearance="primary" disabled={busy || running || !form.hostname.trim() || !form.relayHost.trim()} onClick={apply}>
                  {d ? (d.status === 'FAILED' ? 'Retry' : 'Apply changes') : 'Provision proxy'}
                </Button>
                {d && <Button disabled={busy || running} onClick={() => setConfirm('remove')}>Remove proxy</Button>}
              </div>
            </>
          )}
        </Card>

        <AiPlanCard customerId={customerId} />

        <Card>
          <CardHeader header={<Title3 as="h2">Delete customer</Title3>} />
          <MessageBar intent="warning">
            <MessageBarBody>
              Removes the proxy (if any), then the customer's policy, SMTP users, keys and quarantine. The audit log is kept.
            </MessageBarBody>
          </MessageBar>
          <div><Button disabled={running} onClick={() => setConfirm('delete')}>Delete customer…</Button></div>
          <Text size={200}><RouterLink to={`/operator/audit?customerId=${customerId}`}>This customer's audit entries</RouterLink></Text>
        </Card>
      </div>

      <ConfirmDialog
        open={confirm === 'remove'}
        title="Remove this customer's proxy?"
        confirmLabel="Remove proxy"
        onClose={() => setConfirm(null)}
        onConfirm={async () => {
          await ok(api.DELETE('/admin/v1/tenants/{customerId}/deployment', { params: { path: { customerId } } }));
          refresh();
        }}
      >
        <Text>Mail to {d?.hostname} stops being accepted once the proxy is gone. The customer record stays.</Text>
      </ConfirmDialog>

      <ConfirmDialog
        open={confirm === 'delete'}
        title={`Delete ${customerId}?`}
        confirmLabel="Delete customer"
        typeToConfirm={customerId}
        onClose={() => setConfirm(null)}
        onConfirm={async () => {
          const r = await api.DELETE('/api/v1/customers/{customerId}', { params: { path: { customerId } } });
          if (!r.response.ok) {
            await ok(Promise.resolve(r)).catch((e: unknown) => {
              throw e instanceof ApiError ? e : new Error(String(e));
            });
          }
          refresh();
          // 202: the proxy is being removed first; 204: gone now.
          nav(r.response.status === 202 ? `/operator/tenants/${customerId}` : '/operator/tenants');
        }}
      >
        <Text>This can't be undone.</Text>
      </ConfirmDialog>
    </>
  );
}
