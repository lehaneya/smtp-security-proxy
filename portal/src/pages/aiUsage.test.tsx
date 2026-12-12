import { FluentProvider, webLightTheme } from '@fluentui/react-components';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { AiUsage } from './Overview';

const show = (usage: Parameters<typeof AiUsage>[0]['usage']) =>
  render(<FluentProvider theme={webLightTheme}><AiUsage usage={usage} /></FluentProvider>);

describe('AiUsage', () => {
  it('says when the add-on is not included', () => {
    show({ monthlyTokens: null, usedTokens: 0 });
    expect(screen.getByText(/isn't included/)).toBeTruthy();
  });

  it('shows usage against the budget and warns when exhausted', () => {
    show({ month: '2026-12', tier: 'standard', monthlyTokens: 1000, usedTokens: 1000, requests: 7, percentUsed: 100, exhausted: true });
    expect(screen.getByText(/1,000 of 1,000 tokens used in 2026-12 \(standard\)/)).toBeTruthy();
    expect(screen.getByLabelText('100% of the monthly AI budget used')).toBeTruthy();
    expect(screen.getByText(/Budget used up/)).toBeTruthy();
  });
});
