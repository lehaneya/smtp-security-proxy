import { Button, Dropdown, Option, Text, makeStyles, tokens, useId } from '@fluentui/react-components';
import {
  ChevronDoubleLeftRegular, ChevronDoubleRightRegular, ChevronLeftRegular, ChevronRightRegular,
} from '@fluentui/react-icons';
import { PAGE_SIZES } from './usePagedQuery';

const useStyles = makeStyles({
  root: {
    display: 'flex',
    alignItems: 'center',
    flexWrap: 'wrap',
    gap: tokens.spacingHorizontalS,
    paddingBlock: tokens.spacingVerticalS,
  },
  spacer: { flexGrow: 1 },
  size: { minWidth: '88px' },
});

export interface PagerProps {
  /** Zero-based, as the API counts. */
  page: number;
  totalPages: number;
  totalElements: number;
  size: number;
  onPage: (page: number) => void;
  onSize: (size: number) => void;
  disabled?: boolean;
  /** What is being paged, for screen readers: "messages", "users"… */
  noun?: string;
}

/** Fluent v9 has no pagination control; this is the one every list uses. */
export function Pager({ page, totalPages, totalElements, size, onPage, onSize, disabled, noun = 'items' }: PagerProps) {
  const s = useStyles();
  const sizeId = useId('page-size');
  const last = Math.max(0, totalPages - 1);
  const shown = totalPages === 0 ? 0 : page + 1;
  return (
    <nav className={s.root} aria-label={`Pages of ${noun}`}>
      <Text>
        {totalElements} {noun}
      </Text>
      <span className={s.spacer} />
      <label id={sizeId}>Per page</label>
      <Dropdown
        className={s.size}
        aria-labelledby={sizeId}
        value={String(size)}
        selectedOptions={[String(size)]}
        onOptionSelect={(_, d) => d.optionValue && onSize(Number(d.optionValue))}
        disabled={disabled}
      >
        {PAGE_SIZES.map((n) => (
          <Option key={n} value={String(n)}>{String(n)}</Option>
        ))}
      </Dropdown>
      <Button icon={<ChevronDoubleLeftRegular />} aria-label="First page" disabled={disabled || page <= 0} onClick={() => onPage(0)} />
      <Button icon={<ChevronLeftRegular />} aria-label="Previous page" disabled={disabled || page <= 0} onClick={() => onPage(page - 1)} />
      <Text aria-live="polite" aria-atomic>
        Page {shown} of {totalPages}
      </Text>
      <Button icon={<ChevronRightRegular />} aria-label="Next page" disabled={disabled || page >= last} onClick={() => onPage(page + 1)} />
      <Button icon={<ChevronDoubleRightRegular />} aria-label="Last page" disabled={disabled || page >= last} onClick={() => onPage(last)} />
    </nav>
  );
}
