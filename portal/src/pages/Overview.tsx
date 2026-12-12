import { Card, CardHeader, ProgressBar, Spinner, Text, Title3, makeStyles, tokens } from '@fluentui/react-components';
import { useQuery } from '@tanstack/react-query';
import { api, ok } from '../api/client';
import { formatTime, keys, useCustomer, usePolicyStatus } from '../api/hooks';
import { ErrorBar, PageHeader, PolicyStateBadge } from '../layout/common';
import { RouterLink } from '../layout/RouterLink';
import { useCustomerId } from '../layout/tenant';

const useStyles = makeStyles({
  cards: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(300px, 1fr))', gap: tokens.spacingHorizontalL },
  facts: { display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: `${tokens.spacingVerticalXS} ${tokens.spacingHorizontalL}`, margin: 0 },
  big: { fontSize: tokens.fontSizeHero800, fontWeight: tokens.fontWeightSemibold, lineHeight: tokens.lineHeightHero800 },
});

/** Applied vs. current policy version and quarantine counts. */
export function Overview() {
  const s = useStyles();
  const customerId = useCustomerId();
  const customer = useCustomer(customerId);
  const status = usePolicyStatus(customerId);
  const dayAgo = new Date(Date.now() - 24 * 3600 * 1000);
  dayAgo.setSeconds(0, 0); // stable query key within a minute
  const held = useQuery({
    queryKey: [...keys.quarantine(customerId), 'count', 'HELD'],
    queryFn: () => ok(api.GET('/api/v1/quarantine/{customerId}', { params: { path: { customerId }, query: { status: 'HELD', size: 1 } } })),
  });
  const recent = useQuery({
    queryKey: [...keys.quarantine(customerId), 'count', 'HELD', dayAgo.toISOString()],
    queryFn: () => ok(api.GET('/api/v1/quarantine/{customerId}', { params: { path: { customerId }, query: { status: 'HELD', size: 1, from: dayAgo.toISOString() } } })),
  });

  const ai = useQuery({
    queryKey: ['ai-usage', customerId],
    queryFn: () => ok(api.GET('/api/v1/customers/{customerId}/ai-usage', { params: { path: { customerId } } })),
  });

  const st = status.data;
  return (
    <>
      <PageHeader title={customer.data?.displayName ?? customerId} />
      <ErrorBar error={customer.error} />
      <div className={s.cards}>
        <Card>
          <CardHeader header={<Title3 as="h2">Policy</Title3>} action={st ? <PolicyStateBadge state={st.state} /> : undefined} />
          {status.isLoading ? <Spinner size="small" /> : status.isError ? <ErrorBar error={status.error} /> : (
            <dl className={s.facts}>
              <dt>Current version</dt><dd>{st?.currentVersion ?? '—'}</dd>
              <dt>Running on the proxy</dt><dd>{st?.appliedVersion ?? '—'}</dd>
              <dt>Last delivered</dt><dd>{st?.deliveredVersion ? `v${st.deliveredVersion}, ${formatTime(st.deliveredAt)}` : '—'}</dd>
              <dt>Proxy last checked</dt><dd>{formatTime(st?.lastPolledAt)}</dd>
            </dl>
          )}
          <div><RouterLink to="policy">Edit policy</RouterLink></div>
        </Card>
        <Card>
          <CardHeader header={<Title3 as="h2">Quarantine</Title3>} />
          {held.isError ? <ErrorBar error={held.error} /> : (
            <>
              <Text className={s.big} aria-label={`${held.data?.page?.totalElements ?? 0} messages held`}>
                {held.isLoading ? '…' : held.data?.page?.totalElements ?? 0}
              </Text>
              <Text>messages held · {recent.data?.page?.totalElements ?? '…'} in the last 24 hours</Text>
            </>
          )}
          <div><RouterLink to="quarantine">Review quarantine</RouterLink></div>
        </Card>
        <Card>
          <CardHeader header={<Title3 as="h2">AI inspection</Title3>} />
          {ai.isLoading ? <Spinner size="small" /> : ai.isError ? <ErrorBar error={ai.error} /> : (
            <AiUsage usage={ai.data} />
          )}
        </Card>
        <Card>
          <CardHeader header={<Title3 as="h2">Account</Title3>} />
          <dl className={s.facts}>
            <dt>Customer ID</dt><dd><code>{customerId}</code></dd>
            <dt>Contact</dt><dd>{customer.data?.contactEmail ?? '—'}</dd>
            <dt>Since</dt><dd>{formatTime(customer.data?.createdAt)}</dd>
          </dl>
        </Card>
      </div>
    </>
  );
}

type AiUsageView = {
  month?: string; tier?: string; monthlyTokens?: number | null; usedTokens?: number; requests?: number;
  percentUsed?: number | null; exhausted?: boolean;
};

const fmt = (n: number | undefined | null) => (n ?? 0).toLocaleString();

/** This month's tokens against the add-on budget. */
export function AiUsage({ usage }: { usage: AiUsageView | undefined }) {
  if (!usage || usage.monthlyTokens == null) {
    return <Text>The AI add-on isn't included in your plan. Ask your provider to enable it.</Text>;
  }
  const pct = usage.percentUsed ?? 0;
  return (
    <>
      <Text>
        {fmt(usage.usedTokens)} of {fmt(usage.monthlyTokens)} tokens used in {usage.month}
        {usage.tier ? ` (${usage.tier})` : ''} · {fmt(usage.requests)} messages checked
      </Text>
      <ProgressBar
        value={Math.min(pct, 100) / 100}
        color={usage.exhausted ? 'error' : pct >= 80 ? 'warning' : 'brand'}
        thickness="large"
        aria-label={`${pct}% of the monthly AI budget used`}
      />
      {usage.exhausted && (
        <Text weight="semibold">
          Budget used up: mail is no longer checked by AI this month and follows your policy's fail mode.
        </Text>
      )}
    </>
  );
}
