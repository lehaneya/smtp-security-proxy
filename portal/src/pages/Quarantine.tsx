import {
  Badge, Button, DrawerBody, DrawerHeader, DrawerHeaderTitle, MessageBar, MessageBarBody,
  MessageBarTitle, OverlayDrawer, Spinner, Table, TableBody, TableCell, TableRow, Text, Toolbar,
  ToolbarButton, makeStyles, tokens,
} from '@fluentui/react-components';
import { DeleteRegular, DismissRegular, MailArrowForwardRegular } from '@fluentui/react-icons';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { useNavigate, useParams, useSearchParams } from 'react-router';
import { api, ok } from '../api/client';
import { formatBytes, formatTime, keys, type BulkResult, type QuarantineMessage } from '../api/hooks';
import { ConfirmDialog, ErrorBar, PageHeader } from '../layout/common';
import { useCustomerId } from '../layout/tenant';
import { PagedDataGrid, type PagedColumn } from '../paging/PagedDataGrid';
import { usePagedQuery } from '../paging/usePagedQuery';
import { ChoiceFilter, DateFilter, SearchFilter } from './filters';
import { BecReleaseWarning, describeFinding, isBec } from './aiFindings';
import { decodeMimeWords } from './mimeWords';

const useStyles = makeStyles({
  filters: { display: 'flex', flexWrap: 'wrap', gap: tokens.spacingHorizontalM, alignItems: 'end', marginBottom: tokens.spacingVerticalM },
  subject: { maxWidth: '360px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' },
  headerName: { fontWeight: tokens.fontWeightSemibold, verticalAlign: 'top', whiteSpace: 'nowrap' },
  headerValue: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, wordBreak: 'break-all' },
  facts: { display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: `${tokens.spacingVerticalXS} ${tokens.spacingHorizontalL}`, marginBottom: tokens.spacingVerticalL },
});

const STATUS = [
  { value: 'HELD', label: 'Held' },
  { value: 'RELEASED', label: 'Released' },
  { value: 'DELETED', label: 'Deleted' },
];
const DIRECTION = [
  { value: 'INBOUND', label: 'Inbound' },
  { value: 'OUTBOUND', label: 'Outbound' },
];

type Bulk = 'release' | 'delete';

export function Quarantine() {
  const s = useStyles();
  const customerId = useCustomerId();
  const qc = useQueryClient();
  const nav = useNavigate();
  const [params] = useSearchParams();
  const { messageId } = useParams();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulk, setBulk] = useState<Bulk | null>(null);
  const [single, setSingle] = useState<{ kind: Bulk; id: string } | null>(null);
  const [outcome, setOutcome] = useState<{ kind: Bulk; result: BulkResult } | null>(null);

  const list = usePagedQuery<QuarantineMessage>(keys.quarantine(customerId), (query) =>
    ok(api.GET('/api/v1/quarantine/{customerId}', { params: { path: { customerId }, query } })),
  );
  const f = list.state.filters;
  const status = f.status?.[0] ?? 'HELD';

  // Selection is per page: clear it whenever the page or filters change.
  const key = params.toString();
  useEffect(() => setSelected(new Set()), [key]);

  const refresh = async () => {
    await qc.invalidateQueries({ queryKey: keys.quarantine(customerId) });
    void qc.invalidateQueries({ queryKey: keys.audit(customerId) });
    // An emptied last page steps back one page (usePagedQuery).
  };

  const runBulk = async (kind: Bulk, ids: string[]) => {
    const opts = { params: { path: { customerId } }, body: { ids } };
    const result = await ok(kind === 'release'
      ? api.POST('/api/v1/quarantine/{customerId}/release', opts)
      : api.POST('/api/v1/quarantine/{customerId}/delete', opts));
    setOutcome({ kind, result });
    setSelected(new Set());
    await refresh();
  };

  const open = (m: QuarantineMessage) => nav({ pathname: `/c/${customerId}/quarantine/${m.id}`, search: params.toString() });

  const columns: PagedColumn<QuarantineMessage>[] = [
    { id: 'receivedAt', header: 'Received', sortKey: 'receivedAt', render: (m) => formatTime(m.receivedAt) },
    { id: 'sender', header: 'From', sortKey: 'sender', render: (m) => m.sender },
    { id: 'recipients', header: 'To', render: (m) => m.recipients },
    { id: 'subject', header: 'Subject', render: (m) => <span className={s.subject} title={decodeMimeWords(m.subject ?? '')}>{decodeMimeWords(m.subject ?? '') || '(no subject)'}</span> },
    { id: 'matchedRule', header: 'Rule', sortKey: 'matchedRule', render: (m) => m.matchedRule },
    { id: 'sizeBytes', header: 'Size', sortKey: 'sizeBytes', render: (m) => formatBytes(m.sizeBytes) },
    { id: 'expiresAt', header: 'Expires', sortKey: 'expiresAt', render: (m) => formatTime(m.expiresAt) },
  ];
  if (status !== 'HELD') columns.push({ id: 'status', header: 'Status', render: (m) => <Badge appearance="outline">{m.status}</Badge> });

  const ids = [...selected];
  const becSelected = list.rows.filter((m) => selected.has(m.id!) && isBec(m)).length;
  const singleMessage = single && (list.rows.find((m) => m.id === single.id)
    ?? qc.getQueryData<QuarantineMessage>([...keys.quarantine(customerId), 'message', single.id]));
  return (
    <>
      <PageHeader title="Quarantine" />
      <div className={s.filters} role="search" aria-label="Filter quarantined messages">
        <ChoiceFilter label="Status" value={status} anyLabel="Held" options={STATUS.slice(1)} onChange={(v) => list.setFilter('status', v)} />
        <DateFilter label="Received from" edge="start" value={f.from?.[0]} onChange={(v) => list.setFilter('from', v)} />
        <DateFilter label="Received to" edge="end" value={f.to?.[0]} onChange={(v) => list.setFilter('to', v)} />
        <SearchFilter label="Sender" value={f.sender?.[0]} onChange={(v) => list.setFilter('sender', v)} />
        <SearchFilter label="Recipient" value={f.recipient?.[0]} onChange={(v) => list.setFilter('recipient', v)} />
        <SearchFilter label="Subject" value={f.q?.[0]} onChange={(v) => list.setFilter('q', v)} />
        <SearchFilter label="Rule (exact)" value={f.rule?.[0]} onChange={(v) => list.setFilter('rule', v)} />
        <ChoiceFilter label="Direction" value={f.direction?.[0]} options={DIRECTION} onChange={(v) => list.setFilter('direction', v)} />
        {Object.keys(f).length > 0 && <Button icon={<DismissRegular />} onClick={list.clearFilters}>Clear filters</Button>}
      </div>

      {status === 'HELD' && (
        <Toolbar aria-label="Selected messages">
          <ToolbarButton icon={<MailArrowForwardRegular />} disabled={ids.length === 0} onClick={() => setBulk('release')}>
            Release {ids.length || ''}
          </ToolbarButton>
          <ToolbarButton icon={<DeleteRegular />} disabled={ids.length === 0} onClick={() => setBulk('delete')}>
            Delete {ids.length || ''}
          </ToolbarButton>
        </Toolbar>
      )}

      {outcome && <BulkOutcome kind={outcome.kind} result={outcome.result} onDismiss={() => setOutcome(null)} />}

      <PagedDataGrid
        label="Quarantined messages"
        noun="messages"
        columns={columns}
        rows={list.rows}
        rowId={(m) => m.id!}
        paging={list}
        selection={status === 'HELD' ? { selected, onChange: setSelected } : undefined}
        onRowClick={open}
        empty={<Text>No messages match.</Text>}
      />

      <ConfirmDialog
        open={bulk !== null}
        title={bulk === 'release' ? `Release ${ids.length} message${ids.length === 1 ? '' : 's'}?` : `Delete ${ids.length} message${ids.length === 1 ? '' : 's'}?`}
        confirmLabel={bulk === 'release' ? 'Release' : 'Delete'}
        onClose={() => setBulk(null)}
        onConfirm={() => runBulk(bulk!, ids)}
      >
        {bulk === 'release' && becSelected > 0 && <BecReleaseWarning count={becSelected} />}
        <Text>
          {bulk === 'release'
            ? 'The selected messages are delivered to their recipients now.'
            : 'The selected messages are deleted for good.'}{' '}
          Only messages on this page are selected.
        </Text>
      </ConfirmDialog>

      <ConfirmDialog
        open={single !== null}
        title={single?.kind === 'release' ? 'Release this message?' : 'Delete this message?'}
        confirmLabel={single?.kind === 'release' ? 'Release' : 'Delete'}
        onClose={() => setSingle(null)}
        onConfirm={async () => {
          await runBulk(single!.kind, [single!.id]);
          nav({ pathname: `/c/${customerId}/quarantine`, search: params.toString() });
        }}
      >
        {single?.kind === 'release' && isBec(singleMessage) && <BecReleaseWarning />}
        <Text>{single?.kind === 'release' ? 'It is delivered to its recipients now.' : 'It is deleted for good.'}</Text>
      </ConfirmDialog>

      <MessageDrawer
        customerId={customerId}
        id={messageId}
        onClose={() => nav({ pathname: `/c/${customerId}/quarantine`, search: params.toString() })}
        onAction={(kind, id) => setSingle({ kind, id })}
      />
    </>
  );
}

function BulkOutcome({ kind, result, onDismiss }: { kind: Bulk; result: BulkResult; onDismiss: () => void }) {
  const items = result.results ?? [];
  const done = items.filter((r) => r.result === (kind === 'release' ? 'RELEASED' : 'DELETED'));
  const failed = items.filter((r) => !done.includes(r));
  return (
    <MessageBar intent={failed.length ? 'warning' : 'success'}>
      <MessageBarBody>
        <MessageBarTitle>
          {done.length} {kind === 'release' ? 'released' : 'deleted'}
          {failed.length ? `, ${failed.length} not` : ''}
        </MessageBarTitle>
        {failed.slice(0, 5).map((r) => (
          <div key={r.id}>{r.id}: {r.result}{r.message ? ` (${r.message})` : ''}</div>
        ))}
      </MessageBarBody>
      <Button appearance="transparent" icon={<DismissRegular />} aria-label="Dismiss" onClick={onDismiss} />
    </MessageBar>
  );
}

/** Message details and header fields. The body is never fetched. */
function MessageDrawer({ customerId, id, onClose, onAction }: {
  customerId: string; id?: string; onClose: () => void; onAction: (k: Bulk, id: string) => void;
}) {
  const s = useStyles();
  const meta = useQuery({
    queryKey: [...keys.quarantine(customerId), 'message', id],
    queryFn: () => ok(api.GET('/api/v1/quarantine/{customerId}/{id}', { params: { path: { customerId, id: id! } } })),
    enabled: !!id,
  });
  const headers = useQuery({
    queryKey: [...keys.quarantine(customerId), 'headers', id],
    queryFn: () => ok(api.GET('/api/v1/quarantine/{customerId}/{id}/headers', { params: { path: { customerId, id: id! } } })),
    enabled: !!id,
    retry: false,
  });
  const m = meta.data;
  return (
    <OverlayDrawer open={!!id} position="end" size="large" onOpenChange={(_, d) => !d.open && onClose()}>
      <DrawerHeader>
        <DrawerHeaderTitle action={<Button appearance="subtle" aria-label="Close" icon={<DismissRegular />} onClick={onClose} />}>
          {m ? decodeMimeWords(m.subject ?? '') || '(no subject)' : 'Message'}
        </DrawerHeaderTitle>
      </DrawerHeader>
      <DrawerBody>
        {meta.isLoading && <Spinner />}
        <ErrorBar error={meta.error} />
        {m && (
          <>
            <dl className={s.facts}>
              <dt>Status</dt><dd>{m.status}</dd>
              <dt>From</dt><dd>{m.sender}</dd>
              <dt>To</dt><dd>{m.recipients}</dd>
              <dt>Received</dt><dd>{formatTime(m.receivedAt)}</dd>
              <dt>Rule</dt><dd>{m.matchedRule}</dd>
              <dt>Size</dt><dd>{formatBytes(m.sizeBytes)}</dd>
              <dt>Expires</dt><dd>{formatTime(m.expiresAt)}</dd>
              {(m.aiFindings ?? []).length > 0 && (
                <>
                  <dt>AI findings</dt>
                  <dd>{m.aiFindings!.map((f, i) => <div key={i}>{describeFinding(f)}</div>)}</dd>
                </>
              )}
            </dl>
            {m.status === 'HELD' && isBec(m) && <BecReleaseWarning />}
            {m.status === 'HELD' && (
              <Toolbar aria-label="Message actions">
                <ToolbarButton icon={<MailArrowForwardRegular />} onClick={() => onAction('release', m.id!)}>Release</ToolbarButton>
                <ToolbarButton icon={<DeleteRegular />} onClick={() => onAction('delete', m.id!)}>Delete</ToolbarButton>
              </Toolbar>
            )}
          </>
        )}
        <h3>Headers</h3>
        {headers.isLoading && <Spinner size="small" />}
        <ErrorBar error={headers.error} />
        {headers.data?.truncated && (
          <MessageBar intent="info"><MessageBarBody>The header section is long; only its first part is shown.</MessageBarBody></MessageBar>
        )}
        {headers.data && (
          <Table size="small" aria-label="Message headers">
            <TableBody>
              {(headers.data.headers ?? []).map((h, i) => (
                <TableRow key={i}>
                  <TableCell className={s.headerName}>{h.name}</TableCell>
                  <TableCell className={s.headerValue}>{decodeMimeWords(h.value ?? '')}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </DrawerBody>
    </OverlayDrawer>
  );
}
