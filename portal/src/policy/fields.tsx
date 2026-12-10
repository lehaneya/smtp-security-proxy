import {
  Button, Dropdown, Field, InfoLabel, Input, Option, Switch, Tag, TagGroup, TagPicker, TagPickerControl,
  TagPickerGroup, TagPickerInput, TagPickerList, TagPickerOption, Text, makeStyles, tokens, type InputProps,
} from '@fluentui/react-components';
import { AddRegular } from '@fluentui/react-icons';
import { useEffect, useState } from 'react';
import type { CatalogEntry } from './catalogs';

/**
 * Form controls bound to one value of the policy document. Each reports a cleared field as
 * undefined, which the document adapter turns into a removed key.
 */

const useStyles = makeStyles({
  list: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXS },
  addRow: { display: 'flex', gap: tokens.spacingHorizontalS },
  grow: { flexGrow: 1 },
  info: { maxHeight: '320px', overflowY: 'auto', maxWidth: '360px' },
  infoList: { margin: `${tokens.spacingVerticalXS} 0 0`, paddingLeft: tokens.spacingHorizontalL },
  code: { fontFamily: tokens.fontFamilyMonospace, color: tokens.colorNeutralForeground3 },
});

interface Common {
  label: string;
  hint?: string;
  required?: boolean;
}

export function TextField(props: Common & {
  value: unknown;
  onChange: (v: string | undefined) => void;
  type?: InputProps['type'];
  placeholder?: string;
  validate?: (v: string) => string | undefined;
}) {
  const { label, hint, required, value, onChange, type, placeholder, validate } = props;
  const current = value === undefined || value === null ? '' : String(value);
  const [draft, setDraft] = useState(current);
  useEffect(() => setDraft(current), [current]);
  const error = draft && validate ? validate(draft) : undefined;
  return (
    <Field label={label} hint={hint} required={required} validationMessage={error}>
      <Input
        type={type}
        value={draft}
        placeholder={placeholder}
        onChange={(_, d) => {
          setDraft(d.value);
          // A cleared field is removed from the policy on blur, not mid-edit: removing and
          // re-adding the key while retyping would move it to the end of its block.
          if (d.value !== '' && (!validate || !validate(d.value))) onChange(d.value);
        }}
        onBlur={() => {
          if (draft === '' && current !== '') onChange(undefined);
        }}
      />
    </Field>
  );
}

export function NumberField(props: Common & {
  value: unknown;
  onChange: (v: number | undefined) => void;
  min?: number;
  max?: number;
  step?: number;
  integer?: boolean;
}) {
  const { label, hint, required, value, onChange, min, max, step, integer = true } = props;
  const current = typeof value === 'number' ? String(value) : value === undefined || value === null ? '' : String(value);
  const [draft, setDraft] = useState(current);
  useEffect(() => setDraft(current), [current]);
  const check = (s: string): string | undefined => {
    if (s.trim() === '') return undefined;
    const n = Number(s);
    if (!Number.isFinite(n)) return 'Enter a number';
    if (integer && !Number.isInteger(n)) return 'Enter a whole number';
    if (min !== undefined && n < min) return `At least ${min}`;
    if (max !== undefined && n > max) return `At most ${max}`;
    return undefined;
  };
  const error = check(draft);
  return (
    <Field label={label} hint={hint} required={required} validationMessage={error}>
      <Input
        type="number"
        inputMode={integer ? 'numeric' : 'decimal'}
        min={min}
        max={max}
        step={step ?? (integer ? 1 : 'any')}
        value={draft}
        onChange={(_, d) => {
          setDraft(d.value);
          if (d.value.trim() !== '' && !check(d.value)) onChange(Number(d.value));
        }}
        onBlur={() => {
          if (draft.trim() === '' && current !== '') onChange(undefined);
        }}
      />
    </Field>
  );
}

export function SwitchField(props: Common & { value: unknown; onChange: (v: boolean) => void }) {
  return (
    <Field hint={props.hint}>
      <Switch label={props.label} checked={props.value === true} onChange={(_, d) => props.onChange(d.checked)} />
    </Field>
  );
}

const DURATION = /^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?$/;

/** Seconds in an ISO-8601 time duration such as PT10S or PT1M30S; undefined if it isn't one. */
export function durationSeconds(v: string): number | undefined {
  const m = DURATION.exec(v);
  if (!m || v === 'PT') return undefined;
  return Number(m[1] ?? 0) * 3600 + Number(m[2] ?? 0) * 60 + Number(m[3] ?? 0);
}

export const secondsDuration = (n: number) => `PT${n}S`;

/**
 * A duration stored as ISO-8601 (what java.time.Duration reads), edited as seconds. A stored
 * value that isn't a plain time duration is shown as text, so it stays visible and editable.
 */
export function DurationSecondsField(props: Common & { value: unknown; onChange: (v: string | undefined) => void }) {
  const { value, onChange, ...common } = props;
  const stored = typeof value === 'string' && value !== '' ? value : undefined;
  const seconds = stored === undefined ? undefined : durationSeconds(stored);
  if (stored !== undefined && seconds === undefined) {
    return <TextField {...common} value={stored} validate={isDuration} onChange={onChange} />;
  }
  return (
    <NumberField
      {...common}
      integer={false}
      min={0}
      step={1}
      value={seconds}
      onChange={(n) => onChange(n === undefined ? undefined : secondsDuration(n))}
    />
  );
}

export function ChoiceField(props: Common & {
  value: unknown;
  options: readonly string[];
  labels?: Record<string, string>;
  onChange: (v: string | undefined) => void;
  /** Offer "(none)" to remove the key. */
  clearable?: boolean;
}) {
  const { label, hint, required, value, options, labels, onChange, clearable } = props;
  const v = typeof value === 'string' ? value : '';
  const NONE = '__none__';
  return (
    <Field label={label} hint={hint} required={required}>
      <Dropdown
        value={v ? labels?.[v] ?? v : clearable ? '(none)' : ''}
        selectedOptions={[v || NONE]}
        onOptionSelect={(_, d) => onChange(d.optionValue === NONE ? undefined : d.optionValue)}
      >
        {clearable && <Option value={NONE}>(none)</Option>}
        {options.map((o) => (
          <Option key={o} value={o}>{labels?.[o] ?? o}</Option>
        ))}
      </Dropdown>
    </Field>
  );
}

export function StringListField(props: Common & {
  value: unknown;
  onChange: (v: string[]) => void;
  placeholder?: string;
  validate?: (v: string) => string | undefined;
}) {
  const s = useStyles();
  const items = Array.isArray(props.value) ? props.value.map(String) : [];
  const [draft, setDraft] = useState('');
  const error = draft && props.validate ? props.validate(draft.trim()) : undefined;
  const add = () => {
    const v = draft.trim();
    if (!v || error || items.includes(v)) return;
    props.onChange([...items, v]);
    setDraft('');
  };
  return (
    <Field label={props.label} hint={props.hint} validationMessage={error}>
      <div className={s.list}>
        {items.length > 0 && (
          <TagGroup
            aria-label={props.label}
            onDismiss={(_, d) => props.onChange(items.filter((i) => i !== d.value))}
          >
            {items.map((i) => (
              <Tag key={i} value={i} dismissible dismissIcon={{ 'aria-label': `Remove ${i}` }}>
                {i}
              </Tag>
            ))}
          </TagGroup>
        )}
        <div className={s.addRow}>
          <Input
            className={s.grow}
            aria-label={`Add to ${props.label}`}
            value={draft}
            placeholder={props.placeholder}
            onChange={(_, d) => setDraft(d.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                add();
              }
            }}
          />
          <Button icon={<AddRegular />} onClick={add} disabled={!draft.trim() || !!error}>
            Add
          </Button>
        </div>
      </div>
    </Field>
  );
}

/**
 * A list of values picked from a catalogue, searchable by name, code or detail. Values not in the
 * catalogue can still be typed in (checked by validate), and stored unknown values stay as tags.
 */
export function CatalogPickerField(props: Common & {
  value: unknown;
  onChange: (v: string[]) => void;
  catalog: CatalogEntry[];
  /** Shown when nothing is picked, and first in the info popover. */
  emptyText: string;
  /** Info popover text; the catalogue entries it should list. */
  info: string;
  infoEntries: CatalogEntry[];
  normalize?: (v: string) => string;
  validate?: (v: string) => string | undefined;
}) {
  const s = useStyles();
  const { label, hint, catalog, emptyText, info, infoEntries, normalize = (v) => v, validate } = props;
  const items = Array.isArray(props.value) ? props.value.map(String) : [];
  const [query, setQuery] = useState('');
  const byValue = new Map(catalog.map((e) => [e.value, e]));
  const q = query.trim().toLowerCase();
  const matches = catalog.filter(
    (e) => !items.includes(e.value)
      && (!q || [e.label, e.value, e.detail ?? ''].some((t) => t.toLowerCase().includes(q))),
  );
  const custom = normalize(query.trim());
  const canAddCustom = custom !== '' && !byValue.has(custom) && !items.includes(custom) && !validate?.(custom);
  const describe = (e: CatalogEntry) => (e.detail ? `${e.value} · ${e.detail}` : e.value);
  return (
    <Field
      label={{
        children: (_: unknown, slotProps: React.HTMLAttributes<HTMLLabelElement>) => (
          <InfoLabel
            {...slotProps}
            info={(
              <div className={s.info}>
                <Text>{info}</Text>
                <ul className={s.infoList}>
                  {infoEntries.map((e) => (
                    <li key={e.value}>{e.label} <span className={s.code}>{e.detail ?? e.value}</span></li>
                  ))}
                </ul>
              </div>
            )}
          >
            {label}
          </InfoLabel>
        ),
      }}
      hint={hint}
    >
      <TagPicker
        selectedOptions={items}
        onOptionSelect={(_, d) => {
          // Selecting a picked option again (or dismissing its tag) removes it.
          if (!d.value) return;
          props.onChange(items.includes(d.value) ? items.filter((i) => i !== d.value) : [...items, d.value]);
          setQuery('');
        }}
      >
        <TagPickerControl>
          <TagPickerGroup aria-label={`Selected ${label}`}>
            {items.map((i) => {
              const e = byValue.get(i);
              return (
                <Tag key={i} value={i} shape="rounded" title={e ? describe(e) : i} dismissIcon={{ 'aria-label': `Remove ${e?.label ?? i}` }}>
                  {e?.label ?? i}
                </Tag>
              );
            })}
          </TagPickerGroup>
          <TagPickerInput
            aria-label={`Search ${label}`}
            placeholder={items.length === 0 ? emptyText : 'Search or type to add'}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </TagPickerControl>
        <TagPickerList>
          {canAddCustom && (
            <TagPickerOption value={custom} text={custom}>
              Add “{custom}”
            </TagPickerOption>
          )}
          {matches.map((e) => (
            <TagPickerOption key={e.value} value={e.value} text={e.label} secondaryContent={describe(e)}>
              {e.label}
            </TagPickerOption>
          ))}
          {!canAddCustom && matches.length === 0 && (
            <TagPickerOption value="" text="">
              {q ? 'No matches' : 'Everything is already picked'}
            </TagPickerOption>
          )}
        </TagPickerList>
      </TagPicker>
    </Field>
  );
}

export const isDomain = (v: string) =>
  /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(v) ? undefined : 'Enter a domain, e.g. example.com';

export const isHttpUrl = (v: string) => {
  try {
    const u = new URL(v);
    return u.protocol === 'https:' || u.protocol === 'http:' ? undefined : 'Use an http(s) URL';
  } catch {
    return 'Enter a full URL, e.g. https://hooks.example.com/smtp';
  }
};

export const isEmail = (v: string) => (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v) ? undefined : 'Enter an email address');

export const isDuration = (v: string) =>
  /^P(T(\d+H)?(\d+M)?(\d+(\.\d+)?S)?)$/.test(v) && v !== 'PT' ? undefined : 'ISO-8601 duration, e.g. PT10S';
