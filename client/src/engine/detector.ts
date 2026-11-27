import { detectCardNetwork, validateLuhn, validateVerhoeff } from './luhn';
import {
  DetectorConfig,
  PiiCategory,
  PiiEntity,
  RejectedCandidate,
} from './types';

const PAN_ENTITY_TYPES: Record<string, string> = {
  P: 'Individual',
  C: 'Company',
  H: 'HUF',
  F: 'Firm',
  A: 'AOP',
  T: 'Trust',
  B: 'BOI',
  L: 'Local Authority',
  J: 'Artificial Juridical Person',
  G: 'Government',
};

const CATEGORY_PRIORITY: Record<PiiCategory, number> = {
  CREDIT_CARD: 1,
  EMAIL: 2,
  PAN: 3,
  AADHAAR: 4,
  IP: 5,
  PHONE: 6,
};

const AADHAAR_CONTEXT_RE = /\b(aadhaar|aadhar|uidai|uid|kyc|ekyc|vid)\b/i;
const VERSION_PREFIX_RE = /(?:^|[\s(])(?:v|ver|version|release|build)\s*$/i;

function isValidIPv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

function isValidIPv6(value: string): boolean {
  if (!value.includes(':')) return false;
  const clean = value.split('%')[0];
  const doubleColonParts = clean.split('::');
  if (doubleColonParts.length > 2) return false;

  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    if (left.length + right.length >= 8) return false;
    return [...left, ...right].every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
  }

  const groups = clean.split(':');
  return groups.length === 8 && groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

function normalizeEntityKey(category: PiiCategory, value: string): string {
  switch (category) {
    case 'EMAIL':
      return value.trim().toLowerCase();
    case 'PHONE': {
      const digits = value.replace(/\D/g, '');
      if (digits.length === 12 && digits.startsWith('91')) {
        return digits.slice(2);
      }
      if (digits.length === 11 && digits.startsWith('0')) {
        return digits.slice(1);
      }
      return digits;
    }
    case 'CREDIT_CARD':
    case 'AADHAAR':
      return value.replace(/[\s-]/g, '');
    case 'PAN':
      return value.toUpperCase();
    case 'IP':
      return value.toLowerCase();
  }
}

function hasConsistentCardSeparators(candidate: string): boolean {
  const hasSpace = candidate.includes(' ');
  const hasHyphen = candidate.includes('-');
  if (!hasSpace && !hasHyphen) {
    return /^\d{13,19}$/.test(candidate);
  }
  if (hasSpace && hasHyphen) {
    return false;
  }
  const sep = hasSpace ? ' ' : '-';
  const groups = candidate.split(sep);
  return groups.every((g) => /^\d{3,6}$/.test(g));
}

export interface DetectionOutput {
  entities: PiiEntity[];
  rejectedCandidates: RejectedCandidate[];
}

export function detectPii(text: string, config: DetectorConfig): DetectionOutput {
  if (!text) {
    return { entities: [], rejectedCandidates: [] };
  }

  const rawCandidates: PiiEntity[] = [];
  const rejectedRaw: RejectedCandidate[] = [];

  // 1. Credit Card Candidates (with strict Luhn Mod-10 validation)
  if (config.enabledCategories.CREDIT_CARD) {
    const cardRe = /(?<![0-9A-Za-z])(?:\d[\s-]?){12,18}\d(?![0-9A-Za-z])/g;
    let match: RegExpExecArray | null;
    while ((match = cardRe.exec(text)) !== null) {
      const value = match[0];
      if (!hasConsistentCardSeparators(value)) {
        continue;
      }
      const digits = value.replace(/[\s-]/g, '');
      if (digits.length < 13 || digits.length > 19) {
        continue;
      }

      if (validateLuhn(digits)) {
        rawCandidates.push({
          id: `cc_${match.index}`,
          category: 'CREDIT_CARD',
          value,
          normalizedKey: normalizeEntityKey('CREDIT_CARD', value),
          start: match.index,
          end: match.index + value.length,
          confidence: 'high',
          metadata: {
            luhnValid: true,
            cardNetwork: detectCardNetwork(digits),
          },
        });
      } else {
        rejectedRaw.push({
          value,
          digits,
          start: match.index,
          end: match.index + value.length,
          categoryAttempted: 'CREDIT_CARD',
          reason: 'Failed Luhn (Mod-10) checksum validation',
        });
      }
    }
  }

  // 2. Email Addresses
  if (config.enabledCategories.EMAIL) {
    const emailRe = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])/g;
    let match: RegExpExecArray | null;
    while ((match = emailRe.exec(text)) !== null) {
      const value = match[0];
      rawCandidates.push({
        id: `em_${match.index}`,
        category: 'EMAIL',
        value,
        normalizedKey: normalizeEntityKey('EMAIL', value),
        start: match.index,
        end: match.index + value.length,
        confidence: 'high',
      });
    }
  }

  // 3. Indian PAN ([A-Z]{5}[0-9]{4}[A-Z])
  if (config.enabledCategories.PAN) {
    const panRe = /(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])/g;
    let match: RegExpExecArray | null;
    while ((match = panRe.exec(text)) !== null) {
      const value = match[0];
      const entityChar = value[3];
      rawCandidates.push({
        id: `pan_${match.index}`,
        category: 'PAN',
        value,
        normalizedKey: normalizeEntityKey('PAN', value),
        start: match.index,
        end: match.index + value.length,
        confidence: PAN_ENTITY_TYPES[entityChar] ? 'high' : 'medium',
        metadata: {
          panEntityType: PAN_ENTITY_TYPES[entityChar] ?? 'Unknown Entity Code',
        },
      });
    }
  }

  // 4. Indian Aadhaar (XXXX XXXX XXXX / XXXX-XXXX-XXXX / 12 digits starting 2-9 + optional Verhoeff)
  if (config.enabledCategories.AADHAAR) {
    const aadhaarSpacedRe =
      /(?<![0-9A-Za-z-])(?<![0-9]{4}[\s-])[0-9]{4}([\s-])[0-9]{4}\1[0-9]{4}(?![0-9A-Za-z-]|[\s-][0-9])/g;
    let match: RegExpExecArray | null;
    while ((match = aadhaarSpacedRe.exec(text)) !== null) {
      const value = match[0];
      const digits = value.replace(/[\s-]/g, '');
      if (/^[01]/.test(digits)) {
        rejectedRaw.push({
          value,
          digits,
          start: match.index,
          end: match.index + value.length,
          categoryAttempted: 'AADHAAR',
          reason: 'Invalid Aadhaar prefix (UIDAI numbers cannot start with 0 or 1)',
        });
        continue;
      }

      const verhoeffValid = validateVerhoeff(digits);
      if (config.verifyAadhaarVerhoeff && !verhoeffValid) {
        rejectedRaw.push({
          value,
          digits,
          start: match.index,
          end: match.index + value.length,
          categoryAttempted: 'AADHAAR',
          reason: 'Failed UIDAI Verhoeff checksum validation',
        });
        continue;
      }

      rawCandidates.push({
        id: `aad_${match.index}`,
        category: 'AADHAAR',
        value,
        normalizedKey: normalizeEntityKey('AADHAAR', value),
        start: match.index,
        end: match.index + value.length,
        confidence: 'high',
        metadata: { subtype: 'Formatted 12-digit', verhoeffValid },
      });
    }

    const aadhaarCompactRe = /(?<![0-9A-Za-z-])[2-9][0-9]{11}(?![0-9A-Za-z-])/g;
    while ((match = aadhaarCompactRe.exec(text)) !== null) {
      const value = match[0];
      const contextSlice = text.slice(Math.max(0, match.index - 40), match.index + value.length + 24);
      const hasContext = AADHAAR_CONTEXT_RE.test(contextSlice);

      if (config.strictAadhaarContext && !hasContext) {
        rejectedRaw.push({
          value,
          digits: value,
          start: match.index,
          end: match.index + value.length,
          categoryAttempted: 'AADHAAR',
          reason: 'Compact 12-digit number lacked Aadhaar/UIDAI context in strict mode',
        });
        continue;
      }

      const verhoeffValid = validateVerhoeff(value);
      if (config.verifyAadhaarVerhoeff && !verhoeffValid) {
        rejectedRaw.push({
          value,
          digits: value,
          start: match.index,
          end: match.index + value.length,
          categoryAttempted: 'AADHAAR',
          reason: 'Failed UIDAI Verhoeff checksum validation',
        });
        continue;
      }

      rawCandidates.push({
        id: `aadc_${match.index}`,
        category: 'AADHAAR',
        value,
        normalizedKey: normalizeEntityKey('AADHAAR', value),
        start: match.index,
        end: match.index + value.length,
        confidence: hasContext ? 'high' : 'medium',
        metadata: {
          subtype: hasContext ? 'Contextual 12-digit' : 'Compact 12-digit',
          verhoeffValid,
        },
      });
    }
  }

  // 5. IP Addresses (IPv4 & IPv6)
  if (config.enabledCategories.IP) {
    const ipv4Re = /(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])/g;
    let match: RegExpExecArray | null;
    while ((match = ipv4Re.exec(text)) !== null) {
      const value = match[0];
      const prefixSlice = text.slice(Math.max(0, match.index - 12), match.index);
      if (VERSION_PREFIX_RE.test(prefixSlice)) {
        continue;
      }
      if (!isValidIPv4(value)) {
        rejectedRaw.push({
          value,
          digits: value,
          start: match.index,
          end: match.index + value.length,
          categoryAttempted: 'IP',
          reason: 'Octet out of range (0-255) or invalid leading zero for IPv4',
        });
        continue;
      }
      rawCandidates.push({
        id: `ipv4_${match.index}`,
        category: 'IP',
        value,
        normalizedKey: normalizeEntityKey('IP', value),
        start: match.index,
        end: match.index + value.length,
        confidence: 'high',
        metadata: { subtype: 'IPv4' },
      });
    }

    const ipv6Re = /(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?|(?<![A-Za-z0-9:])::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}|(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![A-Za-z0-9:])/g;
    while ((match = ipv6Re.exec(text)) !== null) {
      const value = match[0];
      if (!isValidIPv6(value)) {
        continue;
      }
      rawCandidates.push({
        id: `ipv6_${match.index}`,
        category: 'IP',
        value,
        normalizedKey: normalizeEntityKey('IP', value),
        start: match.index,
        end: match.index + value.length,
        confidence: 'high',
        metadata: { subtype: 'IPv6' },
      });
    }
  }

  // 6. Phone Numbers (Indian + International)
  if (config.enabledCategories.PHONE) {
    const phonePatterns = [
      /(?<![0-9A-Za-z])(?:\+91[\s.-]?|0)[6-9]\d{4}[\s.-]?\d{5}(?![0-9A-Za-z])/g,
      /(?<![0-9A-Za-z])\+91[\s.-]?[6-9]\d{2}[\s.-]?\d{3}[\s.-]?\d{4}(?![0-9A-Za-z])/g,
      /(?<![0-9A-Za-z-])[6-9]\d{9}(?![0-9A-Za-z-])/g,
      /(?<![0-9A-Za-z-])[6-9]\d{4}[\s-]\d{5}(?![0-9A-Za-z-])/g,
      /(?<![0-9A-Za-z])\+[1-9]\d{0,2}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:\d[\s.-]?){6,12}\d(?![0-9A-Za-z])/g,
      /(?<![0-9A-Za-z])(?:\+?1[\s.-]?)?\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}(?![0-9A-Za-z])/g,
    ];

    for (const phoneRe of phonePatterns) {
      let match: RegExpExecArray | null;
      while ((match = phoneRe.exec(text)) !== null) {
        const value = match[0];
        const digits = value.replace(/\D/g, '');
        if (digits.length < 10 || digits.length > 15) {
          continue;
        }
        if (/^\d{4}-\d{2}-\d{2}$/.test(value)) {
          continue;
        }
        const isIndian =
          value.startsWith('+91') ||
          (digits.length === 10 && /^[6-9]/.test(digits)) ||
          (digits.length === 11 && digits.startsWith('0') && /^[6-9]/.test(digits.slice(1)));

        rawCandidates.push({
          id: `ph_${match.index}`,
          category: 'PHONE',
          value,
          normalizedKey: normalizeEntityKey('PHONE', value),
          start: match.index,
          end: match.index + value.length,
          confidence: 'high',
          metadata: { subtype: isIndian ? 'India' : 'International' },
        });
      }
    }
  }

  rawCandidates.sort((a, b) => {
    const prioDiff = CATEGORY_PRIORITY[a.category] - CATEGORY_PRIORITY[b.category];
    if (prioDiff !== 0) return prioDiff;
    if (a.start !== b.start) return a.start - b.start;
    return b.end - b.start - (a.end - a.start);
  });

  const accepted: PiiEntity[] = [];
  for (const cand of rawCandidates) {
    const overlaps = accepted.some(
      (existing) => cand.start < existing.end && cand.end > existing.start
    );
    if (!overlaps) {
      accepted.push(cand);
    }
  }

  accepted.sort((a, b) => a.start - b.start);

  const rejectedFiltered: RejectedCandidate[] = [];
  for (const rej of rejectedRaw) {
    const overlapsAccepted = accepted.some(
      (ent) => rej.start < ent.end && rej.end > ent.start
    );
    const duplicate = rejectedFiltered.some(
      (existing) => existing.start === rej.start && existing.end === rej.end
    );
    if (!overlapsAccepted && !duplicate) {
      rejectedFiltered.push(rej);
    }
  }
  rejectedFiltered.sort((a, b) => a.start - b.start);

  return {
    entities: accepted,
    rejectedCandidates: rejectedFiltered,
  };
}
