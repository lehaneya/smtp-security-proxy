import { describe, expect, it } from 'vitest';
import { categoryLabel, describeFinding, isBec } from './aiFindings';

describe('AI findings', () => {
  it('spots BEC categories only', () => {
    expect(isBec({ aiFindings: [{ category: 'BEC_PAYMENT_FRAUD', confidence: 0.9 }] })).toBe(true);
    expect(isBec({ aiFindings: [{ category: 'PHISHING', confidence: 0.9 }] })).toBe(false);
    expect(isBec({})).toBe(false);
    expect(isBec(undefined)).toBe(false);
  });

  it('labels categories and findings for people', () => {
    expect(categoryLabel('BEC_ACCOUNT_TAKEOVER')).toBe('BEC account takeover');
    expect(categoryLabel('SOURCE_CODE_LEAK')).toBe('Source code leak');
    expect(describeFinding({ category: 'BEC_IMPERSONATION', confidence: 0.934, severity: 'HIGH',
      reason: 'Gift card request; claims to be the CEO' }))
      .toBe('BEC impersonation 93%, high: Gift card request; claims to be the CEO');
  });
});
