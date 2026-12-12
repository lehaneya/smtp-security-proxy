import {
  Button, Card, CardHeader, Field, Input, ProgressBar, Spinner, Text, Title3, makeStyles, tokens,
} from '@fluentui/react-components';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { api, ok } from '../../api/client';
import { ErrorBar } from '../../layout/common';

const useStyles = makeStyles({
  grid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: tokens.spacingHorizontalM },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, flexWrap: 'wrap' },
});

const fmt = (n: number | undefined | null) => (n ?? 0).toLocaleString('en-US');
const TIER = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$/;

/**
 * Operator only (10e, #98): this month's AI usage for a tenant, and its add-on tier and monthly
 * token budget (`PUT /admin/v1/tenants/{id}/ai-plan`). No budget means no add-on: the gateway
 * refuses the tenant's calls and its proxy applies the policy's fail mode.
 */
export function AiPlanCard({ customerId }: { customerId: string }) {
  const s = useStyles();
  const qc = useQueryClient();
  const usage = useQuery({
    queryKey: ['ai-usage', customerId],
    queryFn: () => ok(api.GET('/api/v1/customers/{customerId}/ai-usage', { params: { path: { customerId } } })),
  });
  const u = usage.data;
  const [tier, setTier] = useState('');
  const [tokens, setTokens] = useState('');
  useEffect(() => {
    if (u) {
      setTier(u.tier ?? '');
      setTokens(u.monthlyTokens != null ? String(u.monthlyTokens) : '');
    }
  }, [u?.tier, u?.monthlyTokens]); // eslint-disable-line react-hooks/exhaustive-deps
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const tierOk = tier.trim() === '' || TIER.test(tier.trim());
  const tokensOk = tokens.trim() === '' || /^\d+$/.test(tokens.trim());

  const save = async (plan: { tier?: string; monthlyTokens?: number }) => {
    setBusy(true);
    setError(null);
    try {
      const view = await ok(api.PUT('/admin/v1/tenants/{customerId}/ai-plan', { params: { path: { customerId } }, body: plan }));
      qc.setQueryData(['ai-usage', customerId], view);
      void qc.invalidateQueries({ queryKey: ['audit-all'] });
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const pct = u?.percentUsed ?? 0;
  return (
    <Card>
      <CardHeader header={<Title3 as="h2">AI add-on</Title3>} />
      {usage.isLoading ? <Spinner size="small" /> : usage.error ? <ErrorBar error={usage.error} /> : (
        <>
          {u?.monthlyTokens == null ? (
            <Text>No AI add-on: the gateway refuses this customer's AI checks, and its proxy applies the policy's fail mode.</Text>
          ) : (
            <>
              <Text>
                {u.tier ? `${u.tier}: ` : ''}{fmt(u.usedTokens)} of {fmt(u.monthlyTokens)} tokens used in {u.month}
                {' '}· {fmt(u.requests)} messages checked
              </Text>
              <ProgressBar
                value={Math.min(pct, 100) / 100}
                color={u.exhausted ? 'error' : pct >= 80 ? 'warning' : 'brand'}
                thickness="large"
                aria-label={`${pct}% of the monthly AI budget used`}
              />
            </>
          )}
          <div className={s.grid}>
            <Field label="Tier" hint="Label for the plan, e.g. standard" validationMessage={tierOk ? undefined : "Up to 40 letters, digits, spaces, '.', '_' or '-'"}>
              <Input value={tier} onChange={(_, v) => setTier(v.value)} />
            </Field>
            <Field label="Monthly token budget" hint="Input plus output tokens per calendar month (UTC)" validationMessage={tokensOk ? undefined : 'A whole number, 0 or more'}>
              <Input inputMode="numeric" value={tokens} onChange={(_, v) => setTokens(v.value)} />
            </Field>
          </div>
          <ErrorBar error={error} />
          <div className={s.row}>
            <Button
              appearance="primary"
              disabled={busy || !tierOk || !tokensOk || tokens.trim() === ''}
              onClick={() => save({ tier: tier.trim() || undefined, monthlyTokens: Number(tokens.trim()) })}
            >
              {u?.monthlyTokens == null ? 'Enable add-on' : 'Save plan'}
            </Button>
            {u?.monthlyTokens != null && (
              <Button disabled={busy} onClick={() => save({})}>Remove add-on</Button>
            )}
          </div>
        </>
      )}
    </Card>
  );
}
