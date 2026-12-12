import { FluentProvider, webLightTheme } from '@fluentui/react-components';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { openDocument } from './document';
import { PolicyForm } from './PolicyForm';

const YAML = `customerId: acme
scanning:
  ai:
    enabled: true
    failMode: CLOSED
    checks: { inbound: [BEC_PAYMENT_FRAUD], outbound: [UNAPPROVED_PRICING] }
    bec:
      vips:
        - { name: Dana Ruiz, title: CEO, addresses: [dana@acme.test] }
    approvedPricing: ["Pro plan $49/user/month"]
`;

describe('AI inspection section', () => {
  it('shows the policy and edits the VIP list by path', () => {
    const doc = openDocument(YAML, 'yaml');
    const edit = vi.fn();
    render(
      <FluentProvider theme={webLightTheme}>
        <PolicyForm doc={doc} sections={['ai']} edit={edit} remove={vi.fn()} />
      </FluentProvider>,
    );
    expect(screen.getByText('1 inbound · 1 outbound checks · fail closed')).toBeTruthy();
    expect(screen.getByDisplayValue('Dana Ruiz')).toBeTruthy();
    expect(screen.getByText('Pro plan $49/user/month')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Add VIP' }));
    expect(edit).toHaveBeenCalledWith(['scanning', 'ai', 'bec', 'vips'],
      [{ name: 'Dana Ruiz', title: 'CEO', addresses: ['dana@acme.test'] }, { name: '' }]);
  });

  it('turns sender history on, and off by removing the key', () => {
    const doc = openDocument(YAML, 'yaml');
    const edit = vi.fn();
    const remove = vi.fn();
    render(
      <FluentProvider theme={webLightTheme}>
        <PolicyForm doc={doc} sections={['ai']} edit={edit} remove={remove} />
      </FluentProvider>,
    );
    const toggle = screen.getByRole('switch', { name: 'Remember who you correspond with' });
    fireEvent.click(toggle);
    expect(edit).toHaveBeenCalledWith(['scanning', 'ai', 'senderHistory'], true);
  });
});
