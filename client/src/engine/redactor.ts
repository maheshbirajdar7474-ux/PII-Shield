import { detectPii } from './detector';
import {
  ALL_PII_CATEGORIES,
  DetectorConfig,
  DiffSegment,
  FullMaskStyle,
  PiiCategory,
  PiiEntity,
  PseudonymEntry,
  SanitizationResult,
} from './types';

const PSEUDONYM_PREFIX: Record<PiiCategory, string> = {
  EMAIL: 'USER',
  PHONE: 'PHONE',
  IP: 'IP',
  PAN: 'PAN',
  AADHAAR: 'AADHAAR',
  CREDIT_CARD: 'CARD',
};

const FULL_MASK_TOKEN: Record<PiiCategory, string> = {
  EMAIL: '[REDACTED_EMAIL]',
  PHONE: '[REDACTED_PHONE]',
  IP: '[REDACTED_IP]',
  PAN: '[REDACTED_PAN]',
  AADHAAR: '[REDACTED_AADHAAR]',
  CREDIT_CARD: '[REDACTED_CARD]',
};

export function maskFull(category: PiiCategory, style: FullMaskStyle): string {
  return style === 'uniform' ? '[REDACTED]' : FULL_MASK_TOKEN[category];
}

export function maskPartial(entity: PiiEntity): string {
  const { category, value } = entity;
  switch (category) {
    case 'CREDIT_CARD': {
      const digits = value.replace(/[\s-]/g, '');
      const last4 = digits.slice(-4);
      if (digits.length === 15) {
        return `XXXX-XXXXXX-X${last4}`;
      }
      return `XXXX-XXXX-XXXX-${last4}`;
    }
    case 'EMAIL': {
      const atIdx = value.indexOf('@');
      if (atIdx <= 0) return '[REDACTED_EMAIL]';
      const local = value.slice(0, atIdx);
      const domain = value.slice(atIdx + 1);
      const localMasked =
        local.length <= 2
          ? `${local[0]}***`
          : `${local[0]}${'*'.repeat(Math.min(4, local.length - 2))}${local[local.length - 1]}`;
      const dotIdx = domain.lastIndexOf('.');
      if (dotIdx > 1) {
        const host = domain.slice(0, dotIdx);
        const tld = domain.slice(dotIdx);
        const hostMasked = `${host[0]}${'*'.repeat(Math.min(3, Math.max(1, host.length - 1)))}${tld}`;
        return `${localMasked}@${hostMasked}`;
      }
      return `${localMasked}@${domain}`;
    }
    case 'PHONE': {
      const digits = value.replace(/\D/g, '');
      const last4 = digits.slice(-4);
      if (value.startsWith('+91')) {
        return `+91-XXXXXX${last4}`;
      }
      if (value.startsWith('+')) {
        const ccMatch = value.match(/^\+(\d{1,3})/);
        const cc = ccMatch ? ccMatch[1] : '';
        return `+${cc}-XXXXXX${last4}`;
      }
      return `XXXXXX${last4}`;
    }
    case 'PAN': {
      // e.g., ABCDE1234F -> AB***123*F or XX***1234F -> keep first 2 and last 1
      return `${value.slice(0, 2)}******${value.slice(-2)}`;
    }
    case 'AADHAAR': {
      const digits = value.replace(/[\s-]/g, '');
      const last4 = digits.slice(-4);
      return `XXXX XXXX ${last4}`;
    }
    case 'IP': {
      if (value.includes(':')) {
        const parts = value.split(':');
        if (parts.length >= 2) {
          return `${parts[0]}:XXXX:XXXX::${parts[parts.length - 1] || '1'}`;
        }
        return 'XXXX::XXXX';
      }
      const octets = value.split('.');
      return `${octets[0]}.${octets[1]}.XXX.XXX`;
    }
  }
}

export class PseudonymRegistry {
  private counters: Record<PiiCategory, number> = {
    EMAIL: 0,
    PHONE: 0,
    IP: 0,
    PAN: 0,
    AADHAAR: 0,
    CREDIT_CARD: 0,
  };

  private map = new Map<string, PseudonymEntry>();

  public resolve(entity: PiiEntity): string {
    const compositeKey = `${entity.category}::${entity.normalizedKey}`;
    const existing = this.map.get(compositeKey);
    if (existing) {
      existing.occurrences += 1;
      return existing.placeholder;
    }

    this.counters[entity.category] += 1;
    const seq = String(this.counters[entity.category]).padStart(2, '0');
    const placeholder = `${PSEUDONYM_PREFIX[entity.category]}_${seq}`;

    this.map.set(compositeKey, {
      placeholder,
      category: entity.category,
      maskedPreview: maskPartial(entity),
      occurrences: 1,
    });

    return placeholder;
  }

  public getLegend(): PseudonymEntry[] {
    return Array.from(this.map.values());
  }
}

export function sanitizeText(
  text: string,
  config: DetectorConfig,
  sharedRegistry?: PseudonymRegistry
): SanitizationResult {
  const startTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const { entities, rejectedCandidates } = detectPii(text, config);
  const registry = sharedRegistry ?? new PseudonymRegistry();

  const countsByCategory: Record<PiiCategory, number> = {
    EMAIL: 0,
    PHONE: 0,
    IP: 0,
    PAN: 0,
    AADHAAR: 0,
    CREDIT_CARD: 0,
  };

  const segments: DiffSegment[] = [];
  const sanitizedParts: string[] = [];
  let cursor = 0;

  for (const entity of entities) {
    if (entity.start > cursor) {
      const plain = text.slice(cursor, entity.start);
      segments.push({
        type: 'text',
        original: plain,
        sanitized: plain,
      });
      sanitizedParts.push(plain);
    }

    countsByCategory[entity.category] += 1;

    let replacement: string;
    let placeholder: string | undefined;

    if (config.mode === 'full') {
      replacement = maskFull(entity.category, config.fullMaskStyle);
    } else if (config.mode === 'partial') {
      replacement = maskPartial(entity);
    } else {
      placeholder = registry.resolve(entity);
      replacement = placeholder;
    }

    segments.push({
      type: 'pii',
      original: entity.value,
      sanitized: replacement,
      category: entity.category,
      placeholder,
      entityId: entity.id,
    });
    sanitizedParts.push(replacement);
    cursor = entity.end;
  }

  if (cursor < text.length) {
    const tail = text.slice(cursor);
    segments.push({
      type: 'text',
      original: tail,
      sanitized: tail,
    });
    sanitizedParts.push(tail);
  }

  const endTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const totalDetected = ALL_PII_CATEGORIES.reduce(
    (sum, cat) => sum + countsByCategory[cat],
    0
  );

  return {
    originalText: text,
    sanitizedText: sanitizedParts.join(''),
    entities,
    rejectedCandidates,
    countsByCategory,
    totalDetected,
    pseudonymLegend: registry.getLegend(),
    segments,
    processingTimeMs: Math.max(0.01, Number((endTime - startTime).toFixed(2))),
  };
}
