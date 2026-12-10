import {
  Button, Dialog, DialogActions, DialogBody, DialogContent, DialogSurface, DialogTitle,
  MessageBar, MessageBarBody, MessageBarTitle, Spinner, Tab, TabList, Text, Title2, Toolbar,
  ToolbarButton, ToolbarDivider, makeStyles, tokens, useToastController, Toast, ToastTitle,
} from '@fluentui/react-components';
import {
  ArrowSyncRegular, CheckmarkCircleRegular, DocumentArrowRightRegular, SaveRegular, ArrowUndoRegular,
} from '@fluentui/react-icons';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Suspense, lazy, useEffect, useMemo, useState } from 'react';
import { useBlocker } from 'react-router';
import { ApiError, errorMessage, type PolicyError } from '../api/problem';
import { keys } from '../api/hooks';
import { rawOk } from '../api/client';
import { useDarkMode } from '../layout/theme-mode';
import { TOASTER_ID } from '../layout/toaster';
import { DiffView } from './DiffView';
import {
  ParseError, contentTypeOf, convert, hasYamlComments, newPolicyTemplate, openDocument,
  type Path, type PolicyDocument, type PolicyFormat,
} from './document';
import { PolicyForm, type Section } from './PolicyForm';
import { fetchPolicy, savePolicy, usePolicy, validatePolicy, type StoredPolicy } from './api';

const RawEditor = lazy(() => import('./RawEditor'));

const useStyles = makeStyles({
  root: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
  head: { display: 'flex', alignItems: 'baseline', gap: tokens.spacingHorizontalM, flexWrap: 'wrap' },
  meta: { color: tokens.colorNeutralForeground3 },
  errors: { margin: 0, paddingInlineStart: tokens.spacingHorizontalL },
});

interface Draft {
  text: string;
  format: PolicyFormat;
  /** The ETag of the version this draft started from; null when creating the first policy. */
  baseEtag: string | null;
  baseText: string;
}

export interface PolicyWorkspaceProps {
  customerId: string;
  title: string;
  sections: Section[];
  /** Show the Form / Raw tabs (the full policy page) or the form alone (Domains, Webhook). */
  showRaw?: boolean;
  /** Extra content under the form, e.g. the webhook test. */
  footer?: (state: { dirty: boolean; saved: StoredPolicy | null }) => React.ReactNode;
}

/**
 * Policy editing: a form and a raw tab over the same text, in the format it was stored in.
 * Save = Validate (dry run), then PUT with If-Match; a 412 opens a conflict dialog with a diff.
 */
export function PolicyWorkspace({ customerId, title, sections, showRaw = false, footer }: PolicyWorkspaceProps) {
  const s = useStyles();
  const qc = useQueryClient();
  const { dispatchToast } = useToastController(TOASTER_ID);
  const dark = useDarkMode();
  const policy = usePolicy(customerId);
  const schema = useQuery({
    queryKey: ['policy-schema'],
    queryFn: async () => (await rawOk('/api/v1/schemas/customer-policy')).json() as Promise<object>,
    staleTime: Infinity,
    enabled: showRaw,
  });

  const [draft, setDraft] = useState<Draft | null>(null);
  const [tab, setTab] = useState<'form' | 'raw'>('form');
  const [busy, setBusy] = useState<'validate' | 'save' | null>(null);
  const [serverErrors, setServerErrors] = useState<PolicyError[]>([]);
  const [message, setMessage] = useState<{ intent: 'success' | 'error'; title: string; body?: string } | null>(null);
  const [conflict, setConflict] = useState<StoredPolicy | null | 'loading'>(null);
  const [convertTo, setConvertTo] = useState<PolicyFormat | null>(null);

  // Start (or restart after a save elsewhere) from what the server holds.
  useEffect(() => {
    if (policy.data === undefined || draft) return;
    const p = policy.data;
    const text = p ? p.text : newPolicyTemplate(customerId);
    setDraft({ text, format: p ? p.format : 'yaml', baseEtag: p ? p.etag : null, baseText: p ? p.text : '' });
  }, [policy.data, draft, customerId]);

  const parsed = useMemo((): { doc: PolicyDocument } | { error: ParseError } | null => {
    if (!draft) return null;
    try {
      return { doc: openDocument(draft.text, draft.format) };
    } catch (e) {
      return { error: e instanceof ParseError ? e : new ParseError(String(e)) };
    }
  }, [draft]);

  const dirty = !!draft && (draft.baseEtag === null || draft.text !== draft.baseText);
  const unsaved = !!draft && draft.baseEtag !== null && draft.text !== draft.baseText;

  // Warn before leaving with unsaved edits: in-app navigation and tab close.
  const blocker = useBlocker(({ currentLocation, nextLocation }) => unsaved && currentLocation.pathname !== nextLocation.pathname);
  useEffect(() => {
    if (!unsaved) return;
    const h = (e: BeforeUnloadEvent) => { e.preventDefault(); };
    window.addEventListener('beforeunload', h);
    return () => window.removeEventListener('beforeunload', h);
  }, [unsaved]);

  if (policy.isLoading || !draft || !parsed) return <Spinner label="Loading policy…" />;
  if (policy.isError) {
    return (
      <MessageBar intent="error">
        <MessageBarBody>{errorMessage(policy.error)}</MessageBarBody>
      </MessageBar>
    );
  }

  const setText = (text: string) => {
    setDraft({ ...draft, text });
    setServerErrors([]);
    setMessage(null);
  };

  const applyEdit = (fn: (doc: PolicyDocument) => void) => {
    if (!('doc' in parsed)) return;
    const doc = openDocument(draft.text, draft.format); // a fresh copy; the memoised one stays as rendered
    fn(doc);
    setText(doc.toString());
  };
  const edit = (path: Path, value: unknown) => applyEdit((d) => d.setOrDelete(path, value));
  const remove = (path: Path) => applyEdit((d) => d.delete(path));

  const report = (e: unknown, what: string) => {
    if (e instanceof ApiError && e.problem.errors?.length) {
      setServerErrors(e.problem.errors);
      setMessage({ intent: 'error', title: `${what}: the policy has ${e.problem.errors.length === 1 ? 'an error' : 'errors'}` });
    } else {
      setMessage({ intent: 'error', title: what, body: errorMessage(e) });
    }
  };

  const validate = async () => {
    setBusy('validate');
    setMessage(null);
    try {
      await validatePolicy(customerId, draft.text, contentTypeOf(draft.format));
      setServerErrors([]);
      setMessage({ intent: 'success', title: 'The policy is valid' });
    } catch (e) {
      report(e, 'Validation failed');
    } finally {
      setBusy(null);
    }
  };

  const save = async (etag: string | null) => {
    setBusy('save');
    setMessage(null);
    try {
      await validatePolicy(customerId, draft.text, contentTypeOf(draft.format));
      const saved = await savePolicy(customerId, draft.text, contentTypeOf(draft.format), etag);
      qc.setQueryData(keys.policy(customerId), saved);
      void qc.invalidateQueries({ queryKey: keys.policyStatus(customerId) });
      void qc.invalidateQueries({ queryKey: keys.versions(customerId) });
      void qc.invalidateQueries({ queryKey: keys.audit(customerId) });
      setDraft({ text: saved.text, format: saved.format, baseEtag: saved.etag, baseText: saved.text });
      setServerErrors([]);
      setConflict(null);
      dispatchToast(<Toast><ToastTitle>Saved as version {saved.version}</ToastTitle></Toast>, { intent: 'success' });
    } catch (e) {
      if (e instanceof ApiError && e.status === 412) {
        setConflict('loading');
        try {
          setConflict(await fetchPolicy(customerId));
        } catch (e2) {
          setConflict(null);
          report(e2, 'Could not load the current policy');
        }
      } else {
        report(e, 'Not saved');
      }
    } finally {
      setBusy(null);
    }
  };

  const discard = () => {
    const p = policy.data ?? null;
    setDraft({ text: p ? p.text : newPolicyTemplate(customerId), format: p ? p.format : 'yaml', baseEtag: p ? p.etag : null, baseText: p ? p.text : '' });
    setServerErrors([]);
    setMessage(null);
  };

  const loadTheirs = (theirs: StoredPolicy | null) => {
    qc.setQueryData(keys.policy(customerId), theirs);
    setDraft({ text: theirs ? theirs.text : newPolicyTemplate(customerId), format: theirs ? theirs.format : 'yaml', baseEtag: theirs?.etag ?? null, baseText: theirs?.text ?? '' });
    setConflict(null);
  };

  const formDisabled = 'error' in parsed;
  const stored = policy.data ?? null;
  const other: PolicyFormat = draft.format === 'yaml' ? 'json' : 'yaml';

  return (
    <div className={s.root}>
      <div className={s.head}>
        <Title2 as="h1">{title}</Title2>
        <Text className={s.meta}>
          {stored ? `Version ${stored.version} · ${draft.format.toUpperCase()}` : 'No policy yet: starting from the template'}
          {unsaved && ' · unsaved changes'}
        </Text>
      </div>

      <Toolbar aria-label="Policy actions">
        <ToolbarButton appearance="primary" icon={<SaveRegular />} disabled={!dirty || !!busy || formDisabledForSave(parsed)} onClick={() => save(draft.baseEtag)}>
          {busy === 'save' ? 'Saving…' : stored ? 'Save' : 'Create policy'}
        </ToolbarButton>
        <ToolbarButton icon={<CheckmarkCircleRegular />} disabled={!!busy} onClick={validate}>
          {busy === 'validate' ? 'Validating…' : 'Validate'}
        </ToolbarButton>
        <ToolbarButton icon={<ArrowUndoRegular />} disabled={!unsaved || !!busy} onClick={discard}>
          Discard changes
        </ToolbarButton>
        <ToolbarButton icon={<ArrowSyncRegular />} disabled={!!busy} onClick={() => { void qc.invalidateQueries({ queryKey: keys.policy(customerId) }); if (!unsaved) setDraft(null); }}>
          Reload
        </ToolbarButton>
        {showRaw && (
          <>
            <ToolbarDivider />
            <ToolbarButton icon={<DocumentArrowRightRegular />} disabled={!!busy || formDisabled} onClick={() => setConvertTo(other)}>
              Convert to {other.toUpperCase()}
            </ToolbarButton>
          </>
        )}
      </Toolbar>

      {message && (
        <MessageBar intent={message.intent}>
          <MessageBarBody>
            <MessageBarTitle>{message.title}</MessageBarTitle>
            {message.body}
            {serverErrors.length > 0 && (
              <ul className={s.errors}>
                {serverErrors.map((e, i) => (
                  <li key={i}>
                    {e.pointer && <code>{e.pointer}</code>} {e.message}
                    {e.line ? ` (line ${e.line}${e.column ? `, column ${e.column}` : ''})` : ''}
                  </li>
                ))}
              </ul>
            )}
          </MessageBarBody>
        </MessageBar>
      )}

      {'error' in parsed && (
        <MessageBar intent="warning">
          <MessageBarBody>
            <MessageBarTitle>The {draft.format.toUpperCase()} doesn't parse</MessageBarTitle>
            {parsed.error.message}
            {parsed.error.line ? ` (line ${parsed.error.line})` : ''}. Fix it on the Raw tab; the form is
            disabled until then.
          </MessageBarBody>
        </MessageBar>
      )}

      {showRaw && (
        <TabList selectedValue={formDisabled ? 'raw' : tab} onTabSelect={(_, d) => setTab(d.value as 'form' | 'raw')}>
          <Tab value="form" disabled={formDisabled}>Form</Tab>
          <Tab value="raw">Raw {draft.format.toUpperCase()}</Tab>
        </TabList>
      )}

      {(!showRaw || (tab === 'form' && !formDisabled)) && 'doc' in parsed && (
        <PolicyForm doc={parsed.doc} sections={sections} edit={edit} remove={remove} customerId={customerId} />
      )}
      {!showRaw && formDisabled && (
        <Text>Open the Policy page to fix the raw text.</Text>
      )}
      {showRaw && (tab === 'raw' || formDisabled) && (
        <Suspense fallback={<Spinner label="Loading editor…" />}>
          <RawEditor
            value={draft.text}
            format={draft.format}
            onChange={setText}
            schema={schema.data ?? null}
            serverErrors={serverErrors}
            dark={dark}
          />
        </Suspense>
      )}

      {footer?.({ dirty: unsaved, saved: stored })}

      {/* 412: someone saved first. */}
      <Dialog open={conflict !== null} modalType="alert">
        <DialogSurface>
          <DialogBody>
            <DialogTitle>Someone else changed this policy</DialogTitle>
            <DialogContent>
              {conflict === 'loading' ? (
                <Spinner label="Loading the current version…" />
              ) : (
                <>
                  <Text block>
                    {conflict
                      ? `Version ${conflict.version} was saved after you started editing. Lines starting with + are yours; - are theirs.`
                      : 'The policy was deleted after you started editing.'}
                  </Text>
                  <DiffView before={conflict?.text ?? ''} after={draft.text} label="Their version compared with yours" autoFocus />
                </>
              )}
            </DialogContent>
            <DialogActions>
              <Button disabled={conflict === 'loading' || !!busy} onClick={() => conflict !== 'loading' && loadTheirs(conflict)}>
                Discard mine, load theirs
              </Button>
              <Button appearance="primary" disabled={conflict === 'loading' || !!busy} onClick={() => conflict !== 'loading' && save(conflict?.etag ?? null)}>
                Save mine over theirs
              </Button>
              <Button appearance="subtle" onClick={() => setConflict(null)}>Cancel</Button>
            </DialogActions>
          </DialogBody>
        </DialogSurface>
      </Dialog>

      {/* Explicit format change; never silent. */}
      <Dialog open={convertTo !== null} onOpenChange={(_, d) => !d.open && setConvertTo(null)}>
        <DialogSurface>
          <DialogBody>
            <DialogTitle>Convert to {convertTo?.toUpperCase()}?</DialogTitle>
            <DialogContent>
              {draft.format === 'yaml' && hasYamlComments(draft.text) ? (
                <MessageBar intent="warning">
                  <MessageBarBody>JSON has no comments: every comment in this policy will be lost.</MessageBarBody>
                </MessageBar>
              ) : null}
              <Text block>The policy will be stored as {convertTo?.toUpperCase()} when you save.</Text>
            </DialogContent>
            <DialogActions>
              <Button
                appearance="primary"
                onClick={() => {
                  if (!convertTo || !('doc' in parsed)) return;
                  setDraft({ ...draft, text: convert(parsed.doc, convertTo), format: convertTo });
                  setConvertTo(null);
                }}
              >
                Convert
              </Button>
              <Button onClick={() => setConvertTo(null)}>Cancel</Button>
            </DialogActions>
          </DialogBody>
        </DialogSurface>
      </Dialog>

      <Dialog open={blocker.state === 'blocked'}>
        <DialogSurface>
          <DialogBody>
            <DialogTitle>Leave without saving?</DialogTitle>
            <DialogContent>Your changes to the policy will be lost.</DialogContent>
            <DialogActions>
              <Button appearance="primary" onClick={() => blocker.proceed?.()}>Leave</Button>
              <Button onClick={() => blocker.reset?.()}>Stay</Button>
            </DialogActions>
          </DialogBody>
        </DialogSurface>
      </Dialog>
    </div>
  );
}

function formDisabledForSave(parsed: { doc: PolicyDocument } | { error: ParseError }): boolean {
  return 'error' in parsed;
}
