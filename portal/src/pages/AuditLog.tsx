import { Button, Text, makeStyles, tokens } from '@fluentui/react-components';
import { DismissRegular } from '@fluentui/react-icons';
import { api, ok } from '../api/client';
import { AUDIT_ACTIONS, formatTime, humanize, keys, type AuditAction, type AuditEvent } from '../api/hooks';
import { PageHeader } from '../layout/common';
import { RouterLink } from '../layout/RouterLink';
import { useCustomerId } from '../layout/tenant';
import { PagedDataGrid, type PagedColumn } from '../paging/PagedDataGrid';
import { usePagedQuery } from '../paging/usePagedQuery';
import { DateFilter, MultiChoiceFilter, SearchFilter } from './filters';

const useStyles = makeStyles({
  filters: { display: 'flex', flexWrap: 'wrap', gap: tokens.spacingHorizontalM, alignItems: 'end', marginBottom: tokens.spacingVerticalM },
  details: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, whiteSpace: 'pre-wrap', wordBreak: 'break-word' },
});

const ACTION_OPTIONS = AUDIT_ACTIONS.map((a) => ({ value: a, label: humanize(a) }));

function details(d: AuditEvent['details']): string {
  if (!d || Object.keys(d).length === 0) return '';
  return Object.entries(d).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`).join('\n');
}

function AuditGrid({ scope }: { scope: { customerId: string } | 'all' }) {
  const s = useStyles();
  const list = usePagedQuery<AuditEvent>(
    scope === 'all' ? ['audit-all'] : keys.audit(scope.customerId),
    (query) =>
      scope === 'all'
        ? ok(api.GET('/admin/v1/audit', { params: { query: query as never } }))
        : ok(api.GET('/api/v1/customers/{customerId}/audit', { params: { path: { customerId: scope.customerId }, query: query as never } })),
  );
  const f = list.state.filters;
  const columns: PagedColumn<AuditEvent>[] = [
    { id: 'occurredAt', header: 'When', sortKey: 'occurredAt', render: (e) => formatTime(e.occurredAt) },
    ...(scope === 'all'
      ? [{ id: 'customerId', header: 'Customer', sortKey: 'customerId', render: (e: AuditEvent) => <RouterLink to={`/operator/tenants/${e.customerId}`}>{e.customerId}</RouterLink> }]
      : []),
    { id: 'actor', header: 'Who', sortKey: 'actor', render: (e) => e.actor },
    { id: 'action', header: 'What', sortKey: 'action', render: (e) => humanize(e.action) },
    { id: 'target', header: 'Target', render: (e) => e.target ?? '' },
    { id: 'details', header: 'Details', render: (e) => <span className={s.details}>{details(e.details)}</span> },
  ];
  return (
    <>
      <div className={s.filters} role="search" aria-label="Filter the audit log">
        <MultiChoiceFilter label="Action" values={f.action ?? []} options={ACTION_OPTIONS} onChange={(v) => list.setFilter('action', v as AuditAction[])} />
        <SearchFilter label="Who" value={f.actor?.[0]} onChange={(v) => list.setFilter('actor', v)} />
        {scope === 'all' && <SearchFilter label="Customer ID" value={f.customerId?.[0]} onChange={(v) => list.setFilter('customerId', v)} />}
        <DateFilter label="From" edge="start" value={f.from?.[0]} onChange={(v) => list.setFilter('from', v)} />
        <DateFilter label="To" edge="end" value={f.to?.[0]} onChange={(v) => list.setFilter('to', v)} />
        {Object.keys(f).length > 0 && <Button icon={<DismissRegular />} onClick={list.clearFilters}>Clear filters</Button>}
      </div>
      <PagedDataGrid label="Audit log" noun="entries" columns={columns} rows={list.rows} rowId={(e) => String(e.id)} paging={list}
        empty={<Text>No entries match.</Text>} />
    </>
  );
}

export function AuditLog() {
  const customerId = useCustomerId();
  return (
    <>
      <PageHeader title="Audit log"><Text block>Every change to this service: who made it and when.</Text></PageHeader>
      <AuditGrid scope={{ customerId }} />
    </>
  );
}

export function OperatorAuditLog() {
  return (
    <>
      <PageHeader title="Audit log (all tenants)" />
      <AuditGrid scope="all" />
    </>
  );
}
