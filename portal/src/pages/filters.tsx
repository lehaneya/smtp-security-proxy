import { Dropdown, Field, Option, SearchBox, makeStyles } from '@fluentui/react-components';
import { DatePicker } from '@fluentui/react-datepicker-compat';
import { useEffect, useState } from 'react';

const useStyles = makeStyles({ narrow: { minWidth: '160px' } });

/** Text filter that writes to the URL after a short pause, not on every key. */
export function SearchFilter({ label, value, onChange }: { label: string; value?: string; onChange: (v: string | undefined) => void }) {
  const [draft, setDraft] = useState(value ?? '');
  useEffect(() => setDraft(value ?? ''), [value]);
  useEffect(() => {
    if (draft === (value ?? '')) return;
    const t = setTimeout(() => onChange(draft.trim() || undefined), 350);
    return () => clearTimeout(t);
  }, [draft, value, onChange]);
  return (
    <Field label={label}>
      <SearchBox value={draft} onChange={(_, d) => setDraft(d.value)} />
    </Field>
  );
}

/**
 * A day picker. `edge` = start: the filter is that day's local midnight; end: the next day's
 * midnight (the API's `to` is exclusive), so "to 3 May" includes all of 3 May.
 */
export function DateFilter({ label, value, edge, onChange }: {
  label: string; value?: string; edge: 'start' | 'end'; onChange: (iso: string | undefined) => void;
}) {
  const s = useStyles();
  const shown = value ? new Date(value) : undefined;
  if (shown && edge === 'end') shown.setDate(shown.getDate() - 1);
  return (
    <Field label={label}>
      <DatePicker
        className={s.narrow}
        value={shown ?? null}
        allowTextInput
        placeholder="Any"
        formatDate={(d) => (d ? d.toLocaleDateString() : '')}
        onSelectDate={(d) => {
          if (!d) return onChange(undefined);
          const day = new Date(d.getFullYear(), d.getMonth(), d.getDate() + (edge === 'end' ? 1 : 0));
          onChange(day.toISOString());
        }}
      />
    </Field>
  );
}

export function ChoiceFilter({ label, value, options, onChange, anyLabel = 'Any' }: {
  label: string; value?: string; options: { value: string; label: string }[]; onChange: (v: string | undefined) => void; anyLabel?: string;
}) {
  const s = useStyles();
  const ANY = '__any__';
  const sel = value ?? ANY;
  return (
    <Field label={label}>
      <Dropdown
        className={s.narrow}
        value={options.find((o) => o.value === value)?.label ?? anyLabel}
        selectedOptions={[sel]}
        onOptionSelect={(_, d) => onChange(d.optionValue === ANY ? undefined : d.optionValue)}
      >
        <Option value={ANY}>{anyLabel}</Option>
        {options.map((o) => <Option key={o.value} value={o.value}>{o.label}</Option>)}
      </Dropdown>
    </Field>
  );
}

export function MultiChoiceFilter({ label, values, options, onChange }: {
  label: string; values: string[]; options: { value: string; label: string }[]; onChange: (v: string[]) => void;
}) {
  return (
    <Field label={label}>
      <Dropdown
        multiselect
        style={{ minWidth: '220px' }}
        value={values.length === 0 ? 'Any' : values.length === 1 ? options.find((o) => o.value === values[0])?.label ?? values[0] : `${values.length} selected`}
        selectedOptions={values}
        onOptionSelect={(_, d) => onChange(d.selectedOptions)}
      >
        {options.map((o) => <Option key={o.value} value={o.value}>{o.label}</Option>)}
      </Dropdown>
    </Field>
  );
}
