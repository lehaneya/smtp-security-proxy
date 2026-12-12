import {
  Accordion, AccordionHeader, AccordionItem, AccordionPanel, Button, Divider, Input, MessageBar,
  MessageBarBody, Text, makeStyles, tokens,
} from '@fluentui/react-components';
import { AddRegular, ArrowDownRegular, ArrowUpRegular, DeleteRegular } from '@fluentui/react-icons';
import { useState } from 'react';
import { AI_CATEGORIES, AI_INBOUND_CATEGORIES, AI_OUTBOUND_CATEGORIES, ATTACHMENT_TYPES, PERSONAL_DATA_TYPES, isEntityName, isMimeType } from './catalogs';
import type { Path, PolicyDocument } from './document';
import { RelayPqcCheck } from './RelayPqcCheck';
import {
  CatalogPickerField, ChoiceField, DurationSecondsField, NumberField, StringListField, SwitchField,
  TextField, isDomain, isEmail, isHttpUrl,
} from './fields';

export type Section = 'scanning' | 'ai' | 'rules' | 'relay' | 'quarantine' | 'domains' | 'limits' | 'webhook';

const CONDITIONS = ['MALWARE_FOUND', 'PII_DETECTED', 'SUSPICIOUS_CONTENT', 'BLOCKED_MIME_TYPE', 'AI_FINDING', 'TLS_NOT_PQC'] as const;
const FAIL_MODES = ['OPEN', 'CLOSED'] as const;
const ACTIONS = ['REJECT', 'QUARANTINE', 'TAG_AND_FORWARD', 'WEBHOOK_ALERT', 'ALLOW'] as const;
const DIRECTIONS = ['INBOUND', 'OUTBOUND', 'ANY'] as const;
const SENDER_NOTICES = ['NONE', 'GENERIC', 'REASON'] as const;
const LABELS: Record<string, string> = {
  MALWARE_FOUND: 'Malware found',
  PII_DETECTED: 'Personal data detected',
  SUSPICIOUS_CONTENT: 'Suspicious content',
  BLOCKED_MIME_TYPE: 'Blocked attachment type',
  TLS_NOT_PQC: 'Arrived without post-quantum TLS',
  AI_FINDING: 'AI finding',
  OPEN: 'Deliver, marked unscanned',
  CLOSED: 'Treat as suspicious (your rule, else retry later)',
  REJECT: 'Reject',
  QUARANTINE: 'Quarantine',
  TAG_AND_FORWARD: 'Tag and forward',
  WEBHOOK_ALERT: 'Webhook alert only',
  ALLOW: 'Allow',
  INBOUND: 'Inbound',
  OUTBOUND: 'Outbound',
  ANY: 'Both directions',
  NONE: 'Nothing',
  GENERIC: 'Held for review, no reason',
  REASON: 'Why, so they can fix it',
};

const TIMEOUT_HINT = 'Blank uses the service limit; can only shorten it';
const BUILT_IN_ATTACHMENTS = ATTACHMENT_TYPES.filter((e) => e.builtIn);

const useStyles = makeStyles({
  sections: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS },
  item: {
    border: `${tokens.strokeWidthThin} solid ${tokens.colorNeutralStroke2}`,
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorNeutralBackground1,
  },
  headerText: { display: 'flex', alignItems: 'baseline', gap: tokens.spacingHorizontalM, flexWrap: 'wrap', minWidth: 0 },
  summary: { color: tokens.colorNeutralForeground3 },
  summaryWarn: { color: tokens.colorPaletteMarigoldForeground2 },
  panel: {
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalM,
    paddingBottom: tokens.spacingVerticalM,
  },
  grid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))',
    gap: tokens.spacingVerticalM + ' ' + tokens.spacingHorizontalL,
  },
  rules: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXS },
  rule: {
    border: `${tokens.strokeWidthThin} solid ${tokens.colorNeutralStroke2}`,
    borderRadius: tokens.borderRadiusMedium,
  },
  ruleHead: { display: 'flex', alignItems: 'center', gap: tokens.spacingHorizontalXS, paddingRight: tokens.spacingHorizontalS },
  grow: { flexGrow: 1, minWidth: 0 },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'end', flexWrap: 'wrap' },
});

export interface PolicyFormProps {
  doc: PolicyDocument;
  sections: Section[];
  edit: (path: Path, value: unknown) => void;
  remove: (path: Path) => void;
  /** Enables checks that call the API (relay post-quantum pre-flight). */
  customerId?: string;
}

const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const len = (x: unknown) => (Array.isArray(x) ? x.length : 0);
const bytes = (n: number) =>
  n >= 1024 * 1024 ? `${+(n / 1024 / 1024).toFixed(1)} MB` : n >= 1024 ? `${+(n / 1024).toFixed(1)} KB` : `${n} bytes`;

/** One-line summaries shown in each collapsed section header. */
function summaries(doc: PolicyDocument): Record<Exclude<Section, 'rules'>, string> {
  const v = (...p: Path) => doc.get(p);
  const engines = [
    v('scanning', 'clamav', 'enabled') === true && 'Malware',
    v('scanning', 'presidio', 'enabled') === true && 'Personal data',
    v('scanning', 'opennlp', 'enabled') === true && 'Content',
    v('scanning', 'tika', 'enabled') === true && 'Attachments',
  ].filter(Boolean);
  const host = v('relay', 'upstreamHost');
  const port = v('relay', 'upstreamPort');
  const retention = v('quarantine', 'retentionDays');
  const maxBytes = v('limits', 'maxMessageBytes');
  const url = v('webhook', 'url');
  const secret = v('webhook', 'secret');
  let hook = 'Not set';
  if (typeof url === 'string' && url) {
    try { hook = new URL(url).host; } catch { hook = url; }
    if (typeof secret === 'string' && secret) hook += ' · signed';
  }
  const ai = v('scanning', 'ai', 'enabled') === true
    ? `${len(v('scanning', 'ai', 'checks', 'inbound'))} inbound · ${len(v('scanning', 'ai', 'checks', 'outbound'))} outbound checks`
      + (v('scanning', 'ai', 'failMode') === 'CLOSED' ? ' · fail closed' : '')
    : 'Off';
  return {
    ai,
    scanning: engines.length ? engines.join(' · ') : 'All checks off',
    relay: typeof host === 'string' && host
      ? `${host}:${port ?? 25}${v('outboundRelay', 'upstreamHost') ? ' · separate outbound' : ''}`
      : 'Not set',
    quarantine: typeof retention === 'number' ? `Keep ${count(retention, 'day')}` : 'Service default',
    domains: `${len(v('domains', 'inbound'))} inbound · ${len(v('domains', 'outbound'))} outbound`,
    limits: typeof maxBytes === 'number' ? `Max ${bytes(maxBytes)}` : 'Service limits',
    webhook: hook,
  };
}

/**
 * The policy as a form, one collapsible section per part of the policy. Every control reads and
 * writes one path of the stored document. With more than two sections they start collapsed.
 */
export function PolicyForm({ doc, sections, edit, remove, customerId }: PolicyFormProps) {
  const s = useStyles();
  const v = (...p: Path) => doc.get(p);
  const sum = summaries(doc);
  return (
    <Accordion multiple collapsible defaultOpenItems={sections.length > 2 ? [] : sections} className={s.sections}>
      {sections.includes('scanning') && (
        <SectionItem value="scanning" title="Scanning" summary={sum.scanning} description="Which checks run on every message.">
          <div className={s.grid}>
            <SwitchField label="Malware scanning (ClamAV)" value={v('scanning', 'clamav', 'enabled')} onChange={(x) => edit(['scanning', 'clamav', 'enabled'], x)} />
            <DurationSecondsField label="Malware scan timeout (seconds)" hint={TIMEOUT_HINT} value={v('scanning', 'clamav', 'timeout')} onChange={(x) => edit(['scanning', 'clamav', 'timeout'], x)} />
            <SwitchField label="Personal data detection (Presidio)" value={v('scanning', 'presidio', 'enabled')} onChange={(x) => edit(['scanning', 'presidio', 'enabled'], x)} />
            <DurationSecondsField label="Personal data scan timeout (seconds)" hint={TIMEOUT_HINT} value={v('scanning', 'presidio', 'timeout')} onChange={(x) => edit(['scanning', 'presidio', 'timeout'], x)} />
            <NumberField label="Detection confidence threshold" hint="0 to 1" integer={false} min={0} max={1} step={0.05} value={v('scanning', 'presidio', 'confidenceThreshold')} onChange={(x) => edit(['scanning', 'presidio', 'confidenceThreshold'], x)} />
            <CatalogPickerField
              label="Personal data types"
              catalog={PERSONAL_DATA_TYPES}
              emptyText="All types"
              info="Leave empty to detect every type below. Pick some to detect only those."
              infoEntries={PERSONAL_DATA_TYPES}
              normalize={(x) => x.toUpperCase()}
              validate={isEntityName}
              value={v('scanning', 'presidio', 'entities')}
              onChange={(x) => edit(['scanning', 'presidio', 'entities'], x)}
            />
            <SwitchField label="Content classification (OpenNLP)" value={v('scanning', 'opennlp', 'enabled')} onChange={(x) => edit(['scanning', 'opennlp', 'enabled'], x)} />
            <SwitchField label="Attachment type checks (Tika)" value={v('scanning', 'tika', 'enabled')} onChange={(x) => edit(['scanning', 'tika', 'enabled'], x)} />
            <NumberField label="Largest attachment scanned (bytes)" min={0} value={v('scanning', 'tika', 'maxAttachmentBytes')} onChange={(x) => edit(['scanning', 'tika', 'maxAttachmentBytes'], x)} />
            <CatalogPickerField
              label="Blocked attachment types"
              catalog={ATTACHMENT_TYPES}
              emptyText={`Built-in list (${BUILT_IN_ATTACHMENTS.length} types)`}
              info="Leave empty to block this built-in list. Picking any types replaces the whole list, so add back the ones you still want blocked."
              infoEntries={BUILT_IN_ATTACHMENTS}
              normalize={(x) => x.toLowerCase()}
              validate={isMimeType}
              value={v('scanning', 'tika', 'blockedMimeTypes')}
              onChange={(x) => edit(['scanning', 'tika', 'blockedMimeTypes'], x)}
            />
          </div>
        </SectionItem>
      )}

      {sections.includes('ai') && <AiSection doc={doc} edit={edit} remove={remove} summary={sum.ai} />}

      {sections.includes('rules') && <RulesSection doc={doc} edit={edit} remove={remove} />}

      {sections.includes('relay') && (
        <SectionItem value="relay" title="Delivery" summary={sum.relay} warn={sum.relay === 'Not set'} description="Where clean mail goes: your own mail server.">
          <div className={s.grid}>
            <TextField label="Mail server host" required value={v('relay', 'upstreamHost')} onChange={(x) => edit(['relay', 'upstreamHost'], x)} />
            <NumberField label="Port" hint="Blank means 25" min={0} max={65535} value={v('relay', 'upstreamPort')} onChange={(x) => edit(['relay', 'upstreamPort'], x)} />
            <SwitchField label="Use TLS when offered" value={v('relay', 'useTls')} onChange={(x) => edit(['relay', 'useTls'], x)} />
            <SwitchField label="Require TLS with a verified certificate" value={v('relay', 'requireStartTls')} onChange={(x) => edit(['relay', 'requireStartTls'], x)} />
            <SwitchField label="Require post-quantum TLS (X25519MLKEM768)" value={v('relay', 'requirePqcKeyExchange')} onChange={(x) => edit(['relay', 'requirePqcKeyExchange'], x)} />
          </div>
          {customerId && (
            <RelayPqcCheck customerId={customerId} host={v('relay', 'upstreamHost')} port={v('relay', 'upstreamPort')} required={v('relay', 'requirePqcKeyExchange') === true} />
          )}
          <Divider />
          <Text weight="semibold">Outbound mail</Text>
          <Text size={200}>Leave the host blank to send outbound mail through the server above.</Text>
          <div className={s.grid}>
            <TextField label="Outbound host" value={v('outboundRelay', 'upstreamHost')} onChange={(x) => (x ? edit(['outboundRelay', 'upstreamHost'], x) : remove(['outboundRelay']))} />
            <NumberField label="Outbound port" min={0} max={65535} value={v('outboundRelay', 'upstreamPort')} onChange={(x) => edit(['outboundRelay', 'upstreamPort'], x)} />
          </div>
        </SectionItem>
      )}

      {sections.includes('quarantine') && (
        <SectionItem value="quarantine" title="Quarantine" summary={sum.quarantine} description="How long held mail is kept, and who hears about it.">
          <div className={s.grid}>
            <NumberField label="Keep held mail for (days)" hint="Blank uses the service default" min={0} max={3650} value={v('quarantine', 'retentionDays')} onChange={(x) => edit(['quarantine', 'retentionDays'], x)} />
            <TextField label="Notify this address" type="email" validate={isEmail} value={v('quarantine', 'adminNotificationEmail')} onChange={(x) => edit(['quarantine', 'adminNotificationEmail'], x)} />
          </div>
        </SectionItem>
      )}

      {sections.includes('domains') && (
        <SectionItem value="domains" title="Domains" summary={sum.domains} description="Recipient domains accepted inbound, and sender domains allowed outbound.">
          <div className={s.grid}>
            <StringListField label="Inbound (recipient) domains" placeholder="example.com" validate={isDomain} value={v('domains', 'inbound')} onChange={(x) => edit(['domains', 'inbound'], x)} />
            <StringListField label="Outbound (sender) domains" placeholder="example.com" validate={isDomain} value={v('domains', 'outbound')} onChange={(x) => edit(['domains', 'outbound'], x)} />
          </div>
        </SectionItem>
      )}

      {sections.includes('limits') && (
        <SectionItem value="limits" title="Limits" summary={sum.limits} description="Can only tighten the service's own limits.">
          <div className={s.grid}>
            <NumberField label="Largest message (bytes)" hint="Blank uses the service limit" min={0} value={v('limits', 'maxMessageBytes')} onChange={(x) => edit(['limits', 'maxMessageBytes'], x)} />
          </div>
        </SectionItem>
      )}

      {sections.includes('webhook') && <WebhookSection doc={doc} edit={edit} remove={remove} summary={sum.webhook} />}
    </Accordion>
  );
}

function SectionItem({ value, title, summary, warn, description, children }: {
  value: Section;
  title: string;
  summary?: string;
  warn?: boolean;
  description?: string;
  children: React.ReactNode;
}) {
  const s = useStyles();
  return (
    <AccordionItem value={value} className={s.item}>
      <AccordionHeader size="large" as="h2">
        <span className={s.headerText}>
          <Text size={400} weight="semibold">{title}</Text>
          {summary && <Text size={200} className={warn ? s.summaryWarn : s.summary}>{summary}</Text>}
        </span>
      </AccordionHeader>
      <AccordionPanel className={s.panel}>
        {description && <Text size={200}>{description}</Text>}
        {children}
      </AccordionPanel>
    </AccordionItem>
  );
}

function RulesSection({ doc, edit, remove }: Omit<PolicyFormProps, 'sections'>) {
  const s = useStyles();
  const rules = (doc.get(['rules']) as Record<string, unknown>[] | undefined) ?? [];
  const [open, setOpen] = useState<number[]>([]);
  const swap = (a: number, b: number) => {
    const ra = rules[a];
    const rb = rules[b];
    edit(['rules', a], rb);
    edit(['rules', b], ra);
    // The open state follows the rule, not the position.
    setOpen((o) => o.map((x) => (x === a ? b : x === b ? a : x)));
  };
  const del = (i: number) => {
    remove(['rules', i]);
    setOpen((o) => o.filter((x) => x !== i).map((x) => (x > i ? x - 1 : x)));
  };
  const add = () => {
    edit(['rules', rules.length], { name: `rule-${rules.length + 1}`, condition: 'MALWARE_FOUND', action: 'QUARANTINE' });
    setOpen((o) => [...o, rules.length]);
  };
  const label = (x: unknown) => (typeof x === 'string' ? LABELS[x] ?? x : '?');
  return (
    <SectionItem
      value="rules"
      title="Rules"
      summary={rules.length ? count(rules.length, 'rule') : 'No rules'}
      warn={rules.length === 0}
      description="Checked in order; the first rule that matches decides what happens."
    >
      {rules.length === 0 && (
        <MessageBar intent="warning">
          <MessageBarBody>No rules: every message is delivered.</MessageBarBody>
        </MessageBar>
      )}
      <Accordion
        multiple
        collapsible
        openItems={open}
        onToggle={(_, d) => setOpen(d.openItems as number[])}
        className={s.rules}
      >
        {rules.map((r, i) => {
          const p = (k: string): Path => ['rules', i, k];
          const action = r.action as string | undefined;
          return (
            <section key={i} className={s.rule} aria-label={`Rule ${i + 1}${r.name ? `: ${r.name}` : ''}`}>
              <AccordionItem value={i}>
                <div className={s.ruleHead}>
                  <AccordionHeader className={s.grow} as="h3">
                    <span className={s.headerText}>
                      <Text weight="semibold">{i + 1}. {String(r.name ?? 'Unnamed rule')}</Text>
                      <Text size={200} className={s.summary}>
                        {label(r.condition)} → {label(r.action)}
                        {typeof r.direction === 'string' && r.direction !== 'ANY' ? ` · ${label(r.direction).toLowerCase()} only` : ''}
                      </Text>
                    </span>
                  </AccordionHeader>
                  <Button appearance="subtle" icon={<ArrowUpRegular />} aria-label="Move rule up" disabled={i === 0} onClick={() => swap(i, i - 1)} />
                  <Button appearance="subtle" icon={<ArrowDownRegular />} aria-label="Move rule down" disabled={i === rules.length - 1} onClick={() => swap(i, i + 1)} />
                  <Button appearance="subtle" icon={<DeleteRegular />} aria-label="Delete rule" onClick={() => del(i)} />
                </div>
                <AccordionPanel className={s.panel}>
                  <div className={s.grid}>
                    <TextField label="Name" value={r.name} onChange={(x) => edit(p('name'), x)} />
                    <ChoiceField label="When" options={CONDITIONS} labels={LABELS} value={r.condition} onChange={(x) => edit(p('condition'), x)} />
                    <ChoiceField label="Direction" options={DIRECTIONS} labels={LABELS} clearable value={r.direction} onChange={(x) => edit(p('direction'), x)} />
                    <ChoiceField label="Then" options={ACTIONS} labels={LABELS} value={r.action} onChange={(x) => edit(p('action'), x)} />
                    {r.condition === 'PII_DETECTED' && (
                      <>
                        <CatalogPickerField
                          label="Only these data types"
                          catalog={PERSONAL_DATA_TYPES}
                          emptyText="Any type"
                          info="Leave empty to match any personal data found. Pick some to match only those."
                          infoEntries={PERSONAL_DATA_TYPES}
                          normalize={(x) => x.toUpperCase()}
                          validate={isEntityName}
                          value={r.entities}
                          onChange={(x) => edit(p('entities'), x)}
                        />
                        <NumberField label="Only when confidence is below" hint="0 to 1; blank means any confidence" integer={false} min={0} max={1} step={0.05} value={r.confidenceBelow} onChange={(x) => edit(p('confidenceBelow'), x)} />
                      </>
                    )}
                    {r.condition === 'AI_FINDING' && (
                      <>
                        <CatalogPickerField
                          label="Only these AI categories"
                          catalog={r.direction === 'INBOUND' ? AI_INBOUND_CATEGORIES : r.direction === 'OUTBOUND' ? AI_OUTBOUND_CATEGORIES : AI_CATEGORIES}
                          emptyText="Any category"
                          info="Leave empty to match any finding. Each category applies to one direction."
                          infoEntries={AI_CATEGORIES}
                          normalize={(x) => x.toUpperCase()}
                          validate={(x) => (AI_CATEGORIES.some((e) => e.value === x) ? undefined : 'Not an AI category')}
                          value={r.categories}
                          onChange={(x) => edit(p('categories'), x)}
                        />
                        <NumberField label="Only at or above confidence" hint="0 to 1; blank means any (the gateway reports 0.5 and up)" integer={false} min={0} max={1} step={0.05} value={r.minConfidence} onChange={(x) => edit(p('minConfidence'), x)} />
                      </>
                    )}
                    {action === 'WEBHOOK_ALERT' && (
                      <ChoiceField label="Then deliver as" hint="Blank means allow" options={ACTIONS.filter((a) => a !== 'WEBHOOK_ALERT')} labels={LABELS} clearable value={r.secondaryAction} onChange={(x) => edit(p('secondaryAction'), x)} />
                    )}
                    {action === 'REJECT' && (
                      <>
                        <NumberField label="SMTP reply code" hint="5xx rejects; 4xx asks the sender to retry" min={400} max={599} value={r.rejectCode} onChange={(x) => edit(p('rejectCode'), x)} />
                        <TextField label="Reply message" value={r.rejectMessage} onChange={(x) => edit(p('rejectMessage'), x)} />
                      </>
                    )}
                    {r.direction !== 'INBOUND' && (action === 'QUARANTINE' || action === 'REJECT'
                      || (action === 'WEBHOOK_ALERT' && (r.secondaryAction === 'QUARANTINE' || r.secondaryAction === 'REJECT'))) && (
                      <>
                        <ChoiceField label="Tell the sender" hint="Outbound mail from your own domains only; inbound senders are never told" options={SENDER_NOTICES} labels={LABELS} clearable value={r.notifySender} onChange={(x) => edit(p('notifySender'), x)} />
                        {r.notifySender === 'REASON' && (
                          <TextField label="Reason given to the sender" hint="One line, up to 200 characters; blank uses a built-in sentence for what matched" value={r.senderReason} onChange={(x) => edit(p('senderReason'), x)} />
                        )}
                      </>
                    )}
                    {action === 'TAG_AND_FORWARD' && (
                      <TextField label="Header tag" value={r.headerTag} onChange={(x) => edit(p('headerTag'), x)} />
                    )}
                    <SwitchField label="Also send a webhook alert" value={r.webhookAlert} onChange={(x) => edit(p('webhookAlert'), x || undefined)} />
                    {(r.webhookAlert === true || action === 'WEBHOOK_ALERT') && (
                      <TextField label="Webhook URL for this rule" hint="Blank uses the policy's webhook" validate={isHttpUrl} value={r.webhookUrl} onChange={(x) => edit(p('webhookUrl'), x)} />
                    )}
                  </div>
                </AccordionPanel>
              </AccordionItem>
            </section>
          );
        })}
      </Accordion>
      <div>
        <Button icon={<AddRegular />} onClick={add}>Add rule</Button>
      </div>
    </SectionItem>
  );
}

/** The signing secret is write-only: the form says whether one is set, never what it is. */
function WebhookSection({ doc, edit, remove, summary }: Omit<PolicyFormProps, 'sections'> & { summary: string }) {
  const s = useStyles();
  const hasSecret = typeof doc.get(['webhook', 'secret']) === 'string' && doc.get(['webhook', 'secret']) !== '';
  const [replacing, setReplacing] = useState(false);
  const [secret, setSecret] = useState('');
  return (
    <SectionItem value="webhook" title="Webhook" summary={summary} description="Alerts for rules that send them are POSTed here, signed with HMAC-SHA256 when a secret is set.">
      <div className={s.grid}>
        <TextField label="Webhook URL" type="url" validate={isHttpUrl} value={doc.get(['webhook', 'url'])} onChange={(x) => edit(['webhook', 'url'], x)} />
      </div>
      <Text weight="semibold">Signing secret</Text>
      {!replacing ? (
        <div className={s.row}>
          <Text>{hasSecret ? 'A secret is set.' : 'No secret: alerts are not signed.'}</Text>
          <Button onClick={() => { setReplacing(true); setSecret(''); }}>{hasSecret ? 'Replace secret' : 'Set secret'}</Button>
          {hasSecret && <Button onClick={() => remove(['webhook', 'secret'])}>Remove secret</Button>}
        </div>
      ) : (
        <div className={s.row}>
          <Input
            type="password"
            autoComplete="new-password"
            aria-label="New signing secret"
            value={secret}
            onChange={(_, d) => setSecret(d.value)}
          />
          <Button appearance="primary" disabled={secret.length < 16} onClick={() => { edit(['webhook', 'secret'], secret); setReplacing(false); setSecret(''); }}>
            Use this secret
          </Button>
          <Button onClick={() => { setReplacing(false); setSecret(''); }}>Cancel</Button>
          <Text size={200}>At least 16 characters. Save the policy to apply it.</Text>
        </div>
      )}
    </SectionItem>
  );
}

type Vip = { name?: string; title?: string; addresses?: string[] };

/** scanning.ai: the AI inspection add-on (Phase 10). */
function AiSection({ doc, edit, remove, summary }: Omit<PolicyFormProps, 'sections'> & { summary: string }) {
  const s = useStyles();
  const v = (...p: Path) => doc.get(['scanning', 'ai', ...p]);
  const at = (...p: Path): Path => ['scanning', 'ai', ...p];
  const vips: Vip[] = Array.isArray(v('bec', 'vips')) ? (v('bec', 'vips') as Vip[]) : [];
  const setVips = (next: Vip[]) => (next.length ? edit(at('bec', 'vips'), next) : remove(at('bec', 'vips')));
  return (
    <SectionItem value="ai" title="AI inspection" summary={summary} description="An AI model reads each message for fraud, leaks and brand problems the other checks can't see. It uses your plan's AI add-on.">
      <div className={s.grid}>
        <SwitchField label="AI inspection" value={v('enabled')} onChange={(x) => edit(at('enabled'), x)} />
        <ChoiceField label="When the AI check can't run" options={FAIL_MODES} labels={LABELS} clearable hint="Blank means deliver, marked unscanned. Suspicious: a Suspicious content rule decides; without one the sender retries later" value={v('failMode')} onChange={(x) => edit(at('failMode'), x)} />
        <DurationSecondsField label="AI check timeout (seconds)" hint="Blank means 8 s; can't exceed the service limit" value={v('timeout')} onChange={(x) => edit(at('timeout'), x)} />
        <NumberField label="Most text sent per message (tokens)" hint="Blank uses the service limit" min={1} value={v('maxInputTokens')} onChange={(x) => edit(at('maxInputTokens'), x)} />
        <CatalogPickerField label="Inbound checks" catalog={AI_INBOUND_CATEGORIES} emptyText="None" info="What the model looks for in mail arriving from the internet." infoEntries={AI_INBOUND_CATEGORIES} normalize={(x) => x.toUpperCase()} validate={(x) => (AI_INBOUND_CATEGORIES.some((e) => e.value === x) ? undefined : 'Not an inbound category')} value={v('checks', 'inbound')} onChange={(x) => edit(at('checks', 'inbound'), x)} />
        <CatalogPickerField label="Outbound checks" catalog={AI_OUTBOUND_CATEGORIES} emptyText="None" info="What the model looks for in mail your users send." infoEntries={AI_OUTBOUND_CATEGORIES} normalize={(x) => x.toUpperCase()} validate={(x) => (AI_OUTBOUND_CATEGORIES.some((e) => e.value === x) ? undefined : 'Not an outbound category')} value={v('checks', 'outbound')} onChange={(x) => edit(at('checks', 'outbound'), x)} />
      </div>
      <Divider />
      <Text weight="semibold">Business email compromise</Text>
      <Text size={200}>People attackers pretend to be, suppliers they imitate, and who may ask for payment changes.</Text>
      {vips.map((vip, i) => (
        <div key={i} className={s.grid} role="group" aria-label={`VIP ${i + 1}`}>
          <TextField label="Name" required value={vip.name} onChange={(x) => setVips(vips.map((o, j) => (j === i ? { ...o, name: x } : o)))} />
          <TextField label="Title" value={vip.title} onChange={(x) => setVips(vips.map((o, j) => (j === i ? { ...o, title: x } : o)))} />
          <StringListField label="Their real addresses" placeholder="dana@example.com" validate={isEmail} value={vip.addresses} onChange={(x) => setVips(vips.map((o, j) => (j === i ? { ...o, addresses: x } : o)))} />
          <div><Button appearance="subtle" icon={<DeleteRegular />} onClick={() => setVips(vips.filter((_, j) => j !== i))}>Remove VIP</Button></div>
        </div>
      ))}
      <div><Button icon={<AddRegular />} onClick={() => setVips([...vips, { name: '' }])}>Add VIP</Button></div>
      <div className={s.grid}>
        <StringListField label="Known vendor domains" placeholder="supplier.com" validate={isDomain} value={v('bec', 'knownVendors')} onChange={(x) => edit(at('bec', 'knownVendors'), x)} />
        <StringListField label="Finance contacts" hint="Who may legitimately ask for payment changes" placeholder="ap@example.com" validate={isEmail} value={v('bec', 'financeContacts')} onChange={(x) => edit(at('bec', 'financeContacts'), x)} />
        <SwitchField label="Remember who you correspond with" hint="Flags first contact and a known vendor's changed bank details. Keeps addresses and the last 4 characters of vendors' account numbers for 400 days" value={v('senderHistory')} onChange={(x) => (x ? edit(at('senderHistory'), true) : remove(at('senderHistory')))} />
      </div>
      <Divider />
      <Text weight="semibold">Outbound context</Text>
      <Text size={200}>What the leak, brand, pricing and claim checks judge against. Sent with every message, so keep it short.</Text>
      <div className={s.grid}>
        <StringListField label="Proprietary terms" placeholder="Project Falcon" value={v('proprietaryTerms')} onChange={(x) => edit(at('proprietaryTerms'), x)} />
        <StringListField label="Forbidden phrases" placeholder="guaranteed returns" value={v('forbiddenPhrases')} onChange={(x) => edit(at('forbiddenPhrases'), x)} />
        <TextField label="Brand voice" hint="Up to 1,000 characters" value={v('brandVoice')} onChange={(x) => edit(at('brandVoice'), x)} />
        <StringListField label="Published facts" placeholder="SLA is 99.9% monthly uptime" value={v('facts')} onChange={(x) => edit(at('facts'), x)} />
        <StringListField label="Approved pricing" placeholder="Pro plan $49/user/month" value={v('approvedPricing')} onChange={(x) => edit(at('approvedPricing'), x)} />
      </div>
    </SectionItem>
  );
}
