import { MessageBar, MessageBarBody, MessageBarTitle } from '@fluentui/react-components';
import type { QuarantineMessage } from '../api/hooks';

type Finding = NonNullable<QuarantineMessage['aiFindings']>[number];

/** Whether the AI inspection flagged the message as business email compromise (Phase 10g). */
export function isBec(m?: QuarantineMessage | null): boolean {
  return !!m?.aiFindings?.some((f) => f.category?.startsWith('BEC_'));
}

/** "BEC_PAYMENT_FRAUD" → "BEC payment fraud". */
export function categoryLabel(category?: string): string {
  if (!category) return '';
  const [first, ...rest] = category.split('_');
  const head = first === 'BEC' ? 'BEC' : first.charAt(0) + first.slice(1).toLowerCase();
  return [head, ...rest.map((w) => w.toLowerCase())].join(' ');
}

export function describeFinding(f: Finding): string {
  const confidence = typeof f.confidence === 'number' ? ` ${Math.round(f.confidence * 100)}%` : '';
  return `${categoryLabel(f.category)}${confidence}${f.severity ? `, ${f.severity.toLowerCase()}` : ''}${f.reason ? `: ${f.reason}` : ''}`;
}

/**
 * Shown before releasing BEC mail: the requester is checked out of band, never through
 * a phone number or address taken from the message itself.
 */
export function BecReleaseWarning({ count }: { count?: number }) {
  return (
    <MessageBar intent="warning" layout="multiline">
      <MessageBarBody>
        <MessageBarTitle>Possible business email compromise{count && count > 1 ? ` (${count} messages)` : ''}</MessageBarTitle>
        Before releasing, check with the person who supposedly sent it, by phone on a number you already
        have. Never use a phone number, address or link from the message.
      </MessageBarBody>
    </MessageBar>
  );
}
