import { describe, expect, it } from 'vitest';
import {
  DEFAULT_DETECTOR_CONFIG,
  detectPii,
  sanitizeCsvDocument,
  sanitizeText,
  validateLuhn,
  validateVerhoeff,
} from '../engine';

describe('Luhn & Verhoeff validators', () => {
  it('accepts valid Visa, Mastercard, and Amex numbers and rejects non-Luhn digits', () => {
    expect(validateLuhn('4532-0151-2830-0362')).toBe(true);
    expect(validateLuhn('5555-5555-5555-4444')).toBe(true);
    expect(validateLuhn('4111111111111111')).toBe(true);
    expect(validateLuhn('378282246310005')).toBe(true);

    expect(validateLuhn('1234 5678 9012 3456')).toBe(false);
    expect(validateLuhn('4111-1111-1111-1112')).toBe(false);
    expect(validateLuhn('0000000000000000')).toBe(false);
  });

  it('validates Aadhaar numbers via UIDAI Verhoeff checksum', () => {
    expect(validateVerhoeff('2345 6789 0124')).toBe(true);
    expect(validateVerhoeff('2345 6789 0123')).toBe(false);
    expect(validateVerhoeff('0123 4567 8901')).toBe(false);
  });
});

describe('Client-side PII detection engine', () => {
  it('detects all 6 PII categories while ignoring false positives', () => {
    const sample = [
      'Build: v2.4.10.1 | Date: 2026-11-27',
      'Email: alice.verma@acme.co.in',
      'Phones: +91 98230 41290 and +1 (415) 555-0192',
      'IPs: 103.24.185.42 and 2001:0db8:85a3:0000:0000:8a2e:0370:7334',
      'Invalid IP: 999.12.0.1',
      'PAN: ABCDE1234F | Aadhaar: 2345 6789 0124 | Invalid Aadhaar: 2345 6789 0123',
      'Valid Card: 4111 1111 1111 1111 | Order ID: 1234 5678 9012 3456',
    ].join('\n');

    const { entities, rejectedCandidates } = detectPii(sample, DEFAULT_DETECTOR_CONFIG);

    const byCat = entities.reduce<Record<string, string[]>>((acc, e) => {
      acc[e.category] = [...(acc[e.category] ?? []), e.value];
      return acc;
    }, {});

    expect(byCat.EMAIL).toEqual(['alice.verma@acme.co.in']);
    expect(byCat.PHONE).toEqual(['+91 98230 41290', '+1 (415) 555-0192']);
    expect(byCat.IP).toEqual([
      '103.24.185.42',
      '2001:0db8:85a3:0000:0000:8a2e:0370:7334',
    ]);
    expect(byCat.PAN).toEqual(['ABCDE1234F']);
    expect(byCat.AADHAAR).toEqual(['2345 6789 0124']);
    expect(byCat.CREDIT_CARD).toEqual(['4111 1111 1111 1111']);

    expect(rejectedCandidates.some((r) => r.value === '1234 5678 9012 3456')).toBe(true);
    expect(rejectedCandidates.some((r) => r.value === '999.12.0.1')).toBe(true);
    expect(rejectedCandidates.some((r) => r.value === '2345 6789 0123')).toBe(true);
  });

  it('supports Full Mask mode in both uniform [REDACTED] and typed styles', () => {
    const input = 'Email: test@example.com, PAN: ABCDE1234F, Card: 4111111111111111';
    const uniformRes = sanitizeText(input, {
      ...DEFAULT_DETECTOR_CONFIG,
      mode: 'full',
      fullMaskStyle: 'uniform',
    });
    expect(uniformRes.sanitizedText).toBe(
      'Email: [REDACTED], PAN: [REDACTED], Card: [REDACTED]'
    );

    const typedRes = sanitizeText(input, {
      ...DEFAULT_DETECTOR_CONFIG,
      mode: 'full',
      fullMaskStyle: 'typed',
    });
    expect(typedRes.sanitizedText).toBe(
      'Email: [REDACTED_EMAIL], PAN: [REDACTED_PAN], Card: [REDACTED_CARD]'
    );
  });

  it('supports Partial Mask mode preserving verification context', () => {
    const input =
      'Email: aarav@fintech.in | Card: 4532-0151-2830-0362 | Aadhaar: 2345 6789 0124 | Phone: +91 98230 41290 | IP: 103.24.185.42 | PAN: ABCDE1234F';
    const res = sanitizeText(input, {
      ...DEFAULT_DETECTOR_CONFIG,
      mode: 'partial',
    });

    expect(res.sanitizedText).toContain('XXXX-XXXX-XXXX-0362');
    expect(res.sanitizedText).toContain('XXXX XXXX 0124');
    expect(res.sanitizedText).toContain('+91-XXXXXX1290');
    expect(res.sanitizedText).toContain('103.24.XXX.XXX');
    expect(res.sanitizedText).toContain('AB******4F');
  });

  it('maintains deterministic Consistent Pseudonymization across case and formatting variations', () => {
    const input = [
      'User1: Priya.Sharma@acme-corp.in called from +91 98765 43210 using 4532-0151-2830-0362.',
      'Later: priya.sharma@acme-corp.in called again from 9876543210 with 4532015128300362.',
      'Second user: ravi.k@acme-corp.in',
    ].join('\n');

    const res = sanitizeText(input, {
      ...DEFAULT_DETECTOR_CONFIG,
      mode: 'pseudonym',
    });

    expect(res.sanitizedText).toContain('User1: USER_01 called from PHONE_01 using CARD_01.');
    expect(res.sanitizedText).toContain(
      'Later: USER_01 called again from PHONE_01 with CARD_01.'
    );
    expect(res.sanitizedText).toContain('Second user: USER_02');
    expect(res.pseudonymLegend.find((l) => l.placeholder === 'USER_01')?.occurrences).toBe(2);
  });

  it('sanitizes CSV files while preserving quoted commas and cross-row pseudonyms', () => {
    const csv = [
      'name,email,card_or_order,notes',
      '"Sharma, Ananya",ananya@niat.edu.in,4532015128300362,"Paid, verified"',
      '"Verma, Kabir",kabir@corp.io,1234 5678 9012 3456,"Non-Luhn order"',
      '"Sharma, Ananya",ananya@niat.edu.in,4532-0151-2830-0362,"Repeat order"',
    ].join('\n');

    const summary = sanitizeCsvDocument(csv, {
      ...DEFAULT_DETECTOR_CONFIG,
      mode: 'pseudonym',
    });

    expect(summary.rowCount).toBe(3);
    expect(summary.columnPiiCounts.email).toBe(3);
    expect(summary.columnPiiCounts.card_or_order).toBe(2);
    expect(summary.sanitizedCsv).toContain('"Sharma, Ananya",USER_01,CARD_01,"Paid, verified"');
    expect(summary.sanitizedCsv).toContain(
      '"Verma, Kabir",USER_02,1234 5678 9012 3456,Non-Luhn order'
    );
    expect(summary.sanitizedCsv).toContain('"Sharma, Ananya",USER_01,CARD_01,Repeat order');
  });
});
