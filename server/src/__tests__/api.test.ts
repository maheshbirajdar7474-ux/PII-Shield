import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../app.js';

describe('AegisPII Metadata Backend & Zero-PII Guard', () => {
  const app = createApp();

  it('returns health status confirming zero-PII enforcement', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
    expect(res.body.zeroPiiTransmissionEnforced).toBe(true);
  });

  it('returns policy presets and initial prompt logs', async () => {
    const presetsRes = await request(app).get('/api/presets');
    expect(presetsRes.status).toBe(200);
    expect(Array.isArray(presetsRes.body.presets)).toBe(true);
    expect(presetsRes.body.presets.length).toBeGreaterThanOrEqual(4);

    const logsRes = await request(app).get('/api/prompt-log');
    expect(logsRes.status).toBe(200);
    expect(Array.isArray(logsRes.body.logs)).toBe(true);
    expect(logsRes.body.logs.length).toBeGreaterThanOrEqual(4);
  });

  it('blocks requests containing raw PII patterns or forbidden raw-text keys', async () => {
    const emailAttempt = await request(app).post('/api/prompt-log').send({
      stage: 'Leak test',
      promptSummary: 'User email is alice.verma@acme.in',
      ruleOutcome: 'Should be blocked',
      categoriesTargeted: ['EMAIL'],
    });
    expect(emailAttempt.status).toBe(400);
    expect(emailAttempt.body.error).toBe('PII_TRANSMISSION_BLOCKED');

    const panAttempt = await request(app).post('/api/prompt-log').send({
      stage: 'PAN leak test',
      promptSummary: 'Check PAN ABCDE1234F',
      ruleOutcome: 'Should be blocked',
    });
    expect(panAttempt.status).toBe(400);
    expect(panAttempt.body.error).toBe('PII_TRANSMISSION_BLOCKED');

    const cardAttempt = await request(app).post('/api/policy-assist').send({
      useCase: 'Card 4532-0151-2830-0362 check',
    });
    expect(cardAttempt.status).toBe(400);
    expect(cardAttempt.body.error).toBe('PII_TRANSMISSION_BLOCKED');

    const rawKeyAttempt = await request(app).post('/api/audit-metadata').send({
      mode: 'full',
      presetId: 'dpdp-strict',
      totalDetected: 1,
      luhnRejectedCount: 0,
      countsByCategory: { EMAIL: 1 },
      inputFormat: 'txt',
      rawText: 'secret',
    });
    expect(rawKeyAttempt.status).toBe(400);
    expect(rawKeyAttempt.body.error).toBe('PII_TRANSMISSION_BLOCKED');
  });

  it('accepts clean anonymized prompt logs, audit counts, and policy-assist queries', async () => {
    const logRes = await request(app).post('/api/prompt-log').send({
      stage: 'Regex Optimization',
      promptSummary: 'Tuned IPv4 boundary check to ignore build versions',
      ruleOutcome: 'Zero false positives on semantic version tags',
      categoriesTargeted: ['IP'],
      author: 'QA Lead',
    });
    expect(logRes.status).toBe(201);
    expect(logRes.body.entry.stage).toBe('Regex Optimization');

    const auditRes = await request(app).post('/api/audit-metadata').send({
      mode: 'pseudonym',
      presetId: 'llm-pseudonym',
      totalDetected: 8,
      luhnRejectedCount: 2,
      countsByCategory: {
        EMAIL: 2,
        PHONE: 2,
        IP: 1,
        PAN: 1,
        AADHAAR: 1,
        CREDIT_CARD: 1,
      },
      inputFormat: 'csv',
    });
    expect(auditRes.status).toBe(201);
    expect(auditRes.body.record.totalDetected).toBe(8);

    const assistRes = await request(app).post('/api/policy-assist').send({
      useCase: 'Sending support tickets to an LLM for clustering',
    });
    expect(assistRes.status).toBe(200);
    expect(assistRes.body.suggestion.recommendedMode).toBe('pseudonym');
  });
});
