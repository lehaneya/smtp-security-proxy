import { fireEvent, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { json, mockFetch, renderAt } from '../../test/render';
import { AiPlanCard } from './AiPlanCard';

const NONE = { customerId: 'acme', month: '2026-12', usedTokens: 0, inputTokens: 0, outputTokens: 0, requests: 0, exhausted: true };
const PLAN = { ...NONE, tier: 'standard', monthlyTokens: 1000, usedTokens: 850, requests: 9, percentUsed: 85, exhausted: false };

describe('AiPlanCard', () => {
  it('enables the add-on with a tier and budget', async () => {
    const calls = mockFetch((c) => (c.method === 'PUT' ? json(PLAN) : json(NONE)));
    renderAt(<AiPlanCard customerId="acme" />, { path: '/t/acme', route: '/t/:id' });

    expect(await screen.findByText(/No AI add-on/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText(/^Tier/), { target: { value: 'standard' } });
    fireEvent.change(screen.getByLabelText(/^Monthly token budget/), { target: { value: '1000' } });
    fireEvent.click(screen.getByRole('button', { name: 'Enable add-on' }));

    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true));
    const put = calls.find((c) => c.method === 'PUT')!;
    expect(put.url).toBe('/admin/v1/tenants/acme/ai-plan');
    expect(JSON.parse(put.body!)).toEqual({ tier: 'standard', monthlyTokens: 1000 });
    expect(await screen.findByText(/standard: 850 of 1,000 tokens used in 2026-12/)).toBeTruthy();
    expect(screen.getByLabelText('85% of the monthly AI budget used')).toBeTruthy();
  });

  it('removes the add-on and refuses a bad budget', async () => {
    const calls = mockFetch((c) => (c.method === 'PUT' ? json(NONE) : json(PLAN)));
    renderAt(<AiPlanCard customerId="acme" />, { path: '/t/acme', route: '/t/:id' });

    await screen.findByText(/850 of 1,000/);
    fireEvent.change(screen.getByLabelText(/^Monthly token budget/), { target: { value: '-5' } });
    expect((screen.getByRole('button', { name: 'Save plan' }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Remove add-on' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true));
    expect(JSON.parse(calls.find((c) => c.method === 'PUT')!.body!)).toEqual({});
    expect(await screen.findByText(/No AI add-on/)).toBeTruthy();
  });
});
