import { NextFunction, Request, Response } from 'express';

const FORBIDDEN_KEYS = new Set([
  'rawtext',
  'originaltext',
  'sanitizedtext',
  'filecontent',
  'rawcontent',
  'piivalues',
  'entities',
  'csvcontent',
]);

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const PAN_RE = /\b[A-Z]{5}[0-9]{4}[A-Z]\b/;
const AADHAAR_RE = /\b[2-9][0-9]{3}[\s-][0-9]{4}[\s-][0-9]{4}\b/;
const PHONE_RE = /(?:\+91[\s.-]?|0)[6-9]\d{4}[\s.-]?\d{5}|\+[1-9]\d{0,2}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:\d[\s.-]?){7,12}\d/;
const CARD_CANDIDATE_RE = /(?:\d[\s-]?){13,19}/g;
const IPV4_RE = /\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/;

function passesLuhn(candidate: string): boolean {
  const digits = candidate.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits) || /^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

export function detectPiiInPayload(value: unknown, path = 'body'): string | null {
  if (value === null || value === undefined) return null;

  if (typeof value === 'string') {
    if (EMAIL_RE.test(value)) return `Email pattern detected in ${path}`;
    if (PAN_RE.test(value)) return `Indian PAN pattern detected in ${path}`;
    if (AADHAAR_RE.test(value)) return `Indian Aadhaar pattern detected in ${path}`;
    if (PHONE_RE.test(value)) return `Phone number pattern detected in ${path}`;
    if (IPV4_RE.test(value)) return `IPv4 address detected in ${path}`;
    const cardMatches = value.match(CARD_CANDIDATE_RE);
    if (cardMatches?.some((m) => passesLuhn(m))) {
      return `Luhn-valid credit card number detected in ${path}`;
    }
    return null;
  }

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      const hit = detectPiiInPayload(value[i], `${path}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }

  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_KEYS.has(k.toLowerCase())) {
        return `Forbidden raw-data field "${k}" rejected by zero-PII boundary`;
      }
      const hit = detectPiiInPayload(v, `${path}.${k}`);
      if (hit) return hit;
    }
  }

  return null;
}

/**
 * Middleware enforcing the non-negotiable rule: zero raw PII may ever be accepted
 * or persisted by the backend metadata API.
 */
export function zeroPiiGuard(req: Request, res: Response, next: NextFunction): void {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    next();
    return;
  }

  const violation = detectPiiInPayload(req.body);
  if (violation) {
    res.status(400).json({
      error: 'PII_TRANSMISSION_BLOCKED',
      message:
        'Backend API strictly rejects payloads containing raw text or PII patterns. All sanitization runs 100% client-side.',
      detail: violation,
    });
    return;
  }

  next();
}
