import {
  Button, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle, Spinner,
  Text, makeStyles, tokens,
} from '@fluentui/react-components';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api, ok } from '../api/client';
import { formatTime, keys, type PolicyVersion } from '../api/hooks';
import { ApiError } from '../api/problem';
import { ConfirmDialog, ErrorBar, PageHeader } from '../layout/common';
import { useCustomerId } from '../layout/tenant';
import { PagedDataGrid, type PagedColumn } from '../paging/PagedDataGrid';
import { usePagedQuery } from '../paging/usePagedQuery';
import { DiffView } from '../policy/DiffView';
import { fetchVersion, restoreVersion, usePolicy } from '../policy/api';

const useStyles = makeStyles({
  pre: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, whiteSpace: 'pre-wrap', maxHeight: '60vh', overflow: 'auto' },
  actions: { display: 'flex', gap: tokens.spacingHorizontalXS },
});

type Mode = { kind: 'view' | 'diff'; version: number };

/** Every saved version: who saved it, its body, a diff against the current one, and restore. */
export function PolicyHistory() {
  const s = useStyles();
  const customerId = useCustomerId();
  const qc = useQueryClient();
  const current = usePolicy(customerId);
  const [mode, setMode] = useState<Mode | null>(null);
  const [restore, setRestore] = useState<number | null>(null);

  const list = usePagedQuery<PolicyVersion>(keys.versions(customerId), (query) =>
    ok(api.GET('/api/v1/policies/{customerId}/versions', { params: { path: { customerId }, query } })),
  );

  const body = useQuery({
    queryKey: ['policy-version', customerId, mode?.version],
    queryFn: () => fetchVersion(customerId, mode!.version),
    enabled: !!mode,
    staleTime: Infinity, // versions never change
  });

  const currentVersion = current.data?.version;
  const columns: PagedColumn<PolicyVersion>[] = [
    { id: 'version', header: 'Version', sortKey: 'version', render: (v) => <>v{v.version}{v.version === currentVersion ? ' (current)' : ''}</> },
    { id: 'createdAt', header: 'Saved', sortKey: 'createdAt', render: (v) => formatTime(v.createdAt) },
    { id: 'actor', header: 'By', render: (v) => v.actor ?? '—' },
    { id: 'format', header: 'Format', render: (v) => (v.contentType?.includes('json') ? 'JSON' : 'YAML') },
    { id: 'note', header: 'Note', render: (v) => (v.restoredFrom ? `Restored from v${v.restoredFrom}` : '') },
    {
      id: 'actions', header: 'Actions', render: (v) => (
        <div className={s.actions}>
          <Button size="small" onClick={() => setMode({ kind: 'view', version: v.version! })}>View</Button>
          <Button size="small" onClick={() => setMode({ kind: 'diff', version: v.version! })} disabled={!current.data}>Compare</Button>
          <Button size="small" onClick={() => setRestore(v.version!)} disabled={v.version === currentVersion}>Restore</Button>
        </div>
      ),
    },
  ];

  return (
    <>
      <PageHeader title="Policy history" />
      <PagedDataGrid label="Policy versions" noun="versions" columns={columns} rows={list.rows} rowId={(v) => String(v.version)} paging={list} />

      <Dialog open={!!mode} onOpenChange={(_, d) => !d.open && setMode(null)}>
        <DialogSurface style={{ maxWidth: '960px', width: '90vw' }}>
          <DialogBody>
            <DialogTitle>
              {mode?.kind === 'diff' ? `Version ${mode.version} compared with the current version (v${currentVersion})` : `Version ${mode?.version}`}
            </DialogTitle>
            <DialogContent>
              {body.isLoading && <Spinner />}
              <ErrorBar error={body.error} />
              {body.data && mode?.kind === 'view' && <pre className={s.pre} tabIndex={0}>{body.data.text}</pre>}
              {body.data && mode?.kind === 'diff' && (
                <>
                  <Text block>- lines are only in v{mode.version}; + lines are only in the current version.</Text>
                  <DiffView before={body.data.text} after={current.data?.text ?? ''} label={`Diff of v${mode.version} and the current version`} />
                </>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={() => setMode(null)}>Close</Button>
            </DialogActions>
          </DialogBody>
        </DialogSurface>
      </Dialog>

      <ConfirmDialog
        open={restore !== null}
        title={`Restore version ${restore}?`}
        confirmLabel="Restore"
        onClose={() => setRestore(null)}
        onConfirm={async () => {
          // Against the version on screen; a 412 means someone saved since.
          try {
            await restoreVersion(customerId, restore!, current.data?.etag ?? null);
          } catch (e) {
            if (e instanceof ApiError && e.status === 412) {
              throw new Error('The policy changed since this page loaded. Close this, check the history, and try again.');
            }
            throw e;
          } finally {
            void qc.invalidateQueries({ queryKey: keys.policy(customerId) });
            void qc.invalidateQueries({ queryKey: keys.versions(customerId) });
            void qc.invalidateQueries({ queryKey: keys.policyStatus(customerId) });
            void qc.invalidateQueries({ queryKey: keys.audit(customerId) });
          }
        }}
      >
        <Text>
          Its content is saved as a new version, and the proxy picks it up on its next check. Nothing in the history
          is lost.
        </Text>
      </ConfirmDialog>
    </>
  );
}
