import { makeStyles, tokens } from '@fluentui/react-components';
import { diffLines } from 'diff';
import { useEffect, useRef } from 'react';

const useStyles = makeStyles({
  pre: {
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase200,
    maxHeight: '50vh',
    overflow: 'auto',
    margin: 0,
    border: `${tokens.strokeWidthThin} solid ${tokens.colorNeutralStroke2}`,
    borderRadius: tokens.borderRadiusMedium,
  },
  line: { display: 'block', whiteSpace: 'pre-wrap', paddingInline: tokens.spacingHorizontalS },
  add: { backgroundColor: tokens.colorPaletteGreenBackground2 },
  del: { backgroundColor: tokens.colorPaletteRedBackground2 },
  same: { color: tokens.colorNeutralForeground3 },
});

/**
 * Line diff of two policy texts. Added and removed lines are marked in text too, not just colour.
 * `autoFocus` moves focus to the diff when it appears, e.g. in a dialog whose content loads after
 * it opens: keyboard and screen-reader users land on what changed, and the dialog's focus trap
 * sees focus on a real element inside it rather than on the dialog surface.
 */
export function DiffView({ before, after, label, autoFocus = false }: { before: string; after: string; label: string; autoFocus?: boolean }) {
  const s = useStyles();
  const ref = useRef<HTMLPreElement>(null);
  useEffect(() => {
    if (autoFocus) ref.current?.focus();
  }, [autoFocus]);
  const parts = diffLines(before, after);
  const same = parts.every((p) => !p.added && !p.removed);
  return (
    <pre ref={ref} className={s.pre} aria-label={label} tabIndex={0}>
      {same && <span className={`${s.line} ${s.same}`}>No differences.</span>}
      {parts.flatMap((p, i) =>
        p.value.replace(/\n$/, '').split('\n').map((line, j) => (
          <span key={`${i}-${j}`} className={`${s.line} ${p.added ? s.add : p.removed ? s.del : s.same}`}>
            {p.added ? '+ ' : p.removed ? '- ' : '  '}
            {line}
          </span>
        )),
      )}
    </pre>
  );
}
